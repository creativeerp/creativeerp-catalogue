#!/usr/bin/env dotnet
#:property PublishAot=false
// store-sync: brings the published add-ons of the CreativeERP add-on store into the catalogue (S3 of the store, decision
// S-Q5: the store never holds the catalogue's key; the catalogue repository's workflow countersigns and publishes).
//
//   dotnet run --file store-sync.cs -- fetch --store <https address> --description catalogue.json --output catalogue.merged.json
//                                           [--downloads downloads] [--key-changes key-changes] [--state store-state]
//   dotnet run --file store-sync.cs -- upload --store <https address> --site site --private private
//   dotnet run --file store-sync.cs -- report --store <https address> --index site/index.json [--state store-state] [--catalogue-url <address>]
//
// S4: fetch also writes, per account with private versions, private/accounts/<account>/catalogue.json (the merged description
// with the account's private versions) and packages.txt (its private package files, downloaded to private/packages/<KEY>/,
// the copies countersigned last time to private/previous/), and the takeover statements to sign to private/takeovers/<id>.json.
// upload gives the store the public index, every account's index (private/accounts/<account>/site/index.json) with their
// signatures, the package files the store does not hold yet, and the signatures private/takeovers/<id>.json.p7s.
//
// fetch reads GET /api/catalogue/v1/export, downloads every published package (checked by SHA-256 and size) to
// downloads/store/<KEY>/<file>, writes the store's key changes to key-changes/store-<id>.zip and the description merged with
// the store's add-ons, revocations and key changes. report sends what the catalogue now lists of the store's versions
// (POST /api/catalogue/v1/published) once the site is deployed. Sign-in: the workflow's OIDC token for the audience
// STORE_AUDIENCE (permissions id-token: write), or a token in STORE_TOKEN (tests). Without --store it changes nothing.
// Only the .NET base library: it runs on a runner with the .NET SDK the workflow installs, no package is restored.

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

return await StoreSync.RunAsync(args);

static class StoreSync
{
    private const string ExportFormat = "CreativeERP.StoreExport";
    private const long MaxPackageBytes = 200L * 1024 * 1024;

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private static readonly Regex Key = new("^[A-Z0-9][A-Z0-9_-]{0,29}$", RegexOptions.CultureInvariant);
    private static readonly Regex FileName = new("^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$", RegexOptions.CultureInvariant);
    private static readonly Regex AccountKey = new("^[a-z][a-z0-9-]{1,39}$", RegexOptions.CultureInvariant);
    private static readonly Regex KeyChangeName = new("^store-[0-9a-f]{32}[.]zip$", RegexOptions.CultureInvariant);
    private static readonly Regex Sha256 = new("^[0-9A-Fa-f]{64}$", RegexOptions.CultureInvariant);
    private static readonly bool InActions = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";

    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args[0] is not ("fetch" or "report" or "upload"))
        {
            Console.Error.WriteLine("Usage: store-sync fetch --store <address> --description <catalogue.json> --output <merged.json> [--private private] | upload --store <address> --site site --private private | report --store <address> --index <index.json>");
            return 2;
        }

        Dictionary<string, string> options;
        try
        {
            options = Options(args[1..]);
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 2;
        }

        try
        {
            return args[0] switch
            {
                "fetch" => await FetchAsync(options),
                "upload" => await UploadAsync(options),
                _ => await ReportAsync(options),
            };
        }
        catch (SyncException ex)
        {
            Annotate("error", ex.Message);
            return 1;
        }
        catch (HttpRequestException ex)
        {
            Annotate("error", $"The store did not answer: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> FetchAsync(Dictionary<string, string> options)
    {
        var descriptionFile = Required(options, "description");
        var output = Required(options, "output");
        var downloads = options.GetValueOrDefault("downloads", "downloads");
        var keyChanges = options.GetValueOrDefault("key-changes", "key-changes");
        var state = options.GetValueOrDefault("state", "store-state");
        var description = JsonNode.Parse(await File.ReadAllTextAsync(descriptionFile))?.AsObject() ?? throw new SyncException($"{descriptionFile} is empty.");
        var fetched = new JsonArray();
        var store = Store(options);
        if (store is null)
        {
            Annotate("notice", "No store address is set: the catalogue holds no add-ons of the store.");
            await WriteAsync(output, description);
            await WriteAsync(Path.Combine(state, "versions.json"), fetched);
            return 0;
        }

        using var http = await ClientAsync(store);
        var export = await GetJsonAsync(http, "api/catalogue/v1/export");
        if (export["format"]?.GetValue<string>() != ExportFormat || export["formatVersion"]?.GetValue<int>() != 1)
        {
            throw new SyncException($"The store answers no {ExportFormat} of version 1; update store-sync.cs from the store's repository.");
        }

        var addOns = ObjectOf(description, "addOns");
        var packages = 0;
        foreach (var addOn in ArrayOf(export, "addOns").OfType<JsonObject>())
        {
            var key = Text(addOn, "key");
            if (addOns.ContainsKey(key))
            {
                throw new SyncException($"{key} is described in {descriptionFile} and published in the store; a key belongs to one place.");
            }

            if (await DescribeAsync(http, addOn, Path.Combine(downloads, "store", key), null, fetched) is { } item)
            {
                addOns[key] = item;
                packages += item["versions"]!.AsObject().Count;
            }
        }

        var revoked = ArrayOf(description, "revoked");
        foreach (var revocation in ArrayOf(export, "revoked").OfType<JsonObject>())
        {
            revoked.Add((JsonNode)new JsonObject
            {
                ["key"] = Text(revocation, "key"), ["version"] = Text(revocation, "version"), ["severity"] = Text(revocation, "severity"), ["reason"] = Text(revocation, "reason"),
            });
        }

        var certificates = ArrayOf(description, "revokedCertificates");
        foreach (var revocation in ArrayOf(export, "revokedCertificates").OfType<JsonObject>())
        {
            var entry = new JsonObject { ["thumbprint"] = Text(revocation, "thumbprint"), ["severity"] = Text(revocation, "severity"), ["reason"] = Text(revocation, "reason") };
            CopyText(revocation, entry, "from");
            certificates.Add((JsonNode)entry);
        }

        var revokedPackages = ArrayOf(description, "revokedPackages");
        foreach (var revocation in ArrayOf(export, "revokedPackages").OfType<JsonObject>())
        {
            var entry = new JsonObject { ["sha256"] = Text(revocation, "sha256"), ["severity"] = Text(revocation, "severity"), ["reason"] = Text(revocation, "reason") };
            CopyText(revocation, entry, "key");
            CopyText(revocation, entry, "version");
            revokedPackages.Add((JsonNode)entry);
        }

        var changes = ArrayOf(description, "keyChanges");
        var outputFolder = Path.GetDirectoryName(Path.GetFullPath(output))!;
        foreach (var change in ArrayOf(export, "keyChanges").OfType<JsonObject>())
        {
            var name = Text(change, "name");
            if (!KeyChangeName.IsMatch(name))
            {
                throw new SyncException($"The store names a key change \"{name}\"; the names are store-<32 hex digits>.zip.");
            }

            Directory.CreateDirectory(keyChanges);
            var file = Path.Combine(keyChanges, name);
            await File.WriteAllBytesAsync(file, Convert.FromBase64String(Text(change, "file")));
            changes.Add((JsonNode)JsonValue.Create(Path.GetRelativePath(outputFolder, Path.GetFullPath(file)).Replace(Path.DirectorySeparatorChar, '/')));
        }

        // S4: an index per account with its private versions (built and signed by the workflow), and the takeover statements to sign
        var privateFolder = options.GetValueOrDefault("private", "private");
        var privateCount = 0;
        foreach (var catalogue in ArrayOf(export, "privateCatalogues").OfType<JsonObject>())
        {
            var account = Text(catalogue, "account");
            if (!AccountKey.IsMatch(account))
            {
                throw new SyncException($"The store names a private catalogue for the invalid account \"{account}\".");
            }

            var folder = Path.Combine(privateFolder, "accounts", account);
            var own = (JsonObject)description.DeepClone();
            // The key changes are paths relative to the description; this one lies elsewhere
            if (own["keyChanges"] is JsonArray ownChanges)
            {
                for (var i = 0; i < ownChanges.Count; i++)
                {
                    var full = Path.GetFullPath(Path.Combine(outputFolder, ownChanges[i]!.GetValue<string>()));
                    ownChanges[i] = Path.GetRelativePath(Path.GetFullPath(folder), full).Replace(Path.DirectorySeparatorChar, '/');
                }
            }

            var ownAddOns = ObjectOf(own, "addOns");
            var names = new List<string>();
            foreach (var addOn in ArrayOf(catalogue, "addOns").OfType<JsonObject>())
            {
                var key = Text(addOn, "key");
                var item = await DescribeAsync(http, addOn, Path.Combine(privateFolder, "packages", key), Path.Combine(privateFolder, "previous"), null, names);
                if (item is null)
                {
                    continue;
                }

                if (ownAddOns[key] is JsonObject listed)
                {
                    // A private version of a public add-on: one publisher key per add-on in the index
                    var thumbprint = listed["publisher"]?["thumbprint"]?.GetValue<string>();
                    if (!string.Equals(thumbprint, item["publisher"]!["thumbprint"]!.GetValue<string>(), StringComparison.OrdinalIgnoreCase))
                    {
                        Annotate("notice", $"The private versions of {key} for {account} are signed with another key than its public versions and stay out of the account's index.");
                        continue;
                    }

                    var versions = ObjectOf(listed, "versions");
                    foreach (var (number, entry) in item["versions"]!.AsObject().ToList())
                    {
                        versions[number] = entry!.DeepClone();
                    }
                }
                else
                {
                    ownAddOns[key] = item;
                }
            }

            await WriteAsync(Path.Combine(folder, "catalogue.json"), own);
            Directory.CreateDirectory(folder);
            await File.WriteAllLinesAsync(Path.Combine(folder, "packages.txt"), names.Distinct(StringComparer.Ordinal));
            privateCount++;
        }

        var takeovers = 0;
        foreach (var takeover in ArrayOf(export, "takeovers").OfType<JsonObject>())
        {
            if (!Guid.TryParseExact(Text(takeover, "id"), "D", out var id))
            {
                throw new SyncException("The store names a takeover statement without a valid ID.");
            }

            Directory.CreateDirectory(Path.Combine(privateFolder, "takeovers"));
            await File.WriteAllBytesAsync(Path.Combine(privateFolder, "takeovers", $"{id:D}.json"), Convert.FromBase64String(Text(takeover, "document")));
            takeovers++;
        }

        await WriteAsync(output, description);
        await WriteAsync(Path.Combine(state, "versions.json"), fetched);
        Console.WriteLine($"Private catalogues: {privateCount}; takeover statements to sign: {takeovers}.");
        Console.WriteLine($"The store gave {fetched.Count} versions ({packages} packages), {revoked.Count} revoked versions, {certificates.Count} revoked certificates, "
                          + $"{revokedPackages.Count} revoked packages and {changes.Count} key changes in all.");
        return 0;
    }

    /// <summary>
    /// The description of an add-on of the export with its packages downloaded into <paramref name="folder"/> (checked by
    /// SHA-256 and size); with <paramref name="previousFolder"/> also the copy countersigned last time, so the hash stays.
    /// Only versions signed with the key of the newest version count. Null when none is left.
    /// </summary>
    private static async Task<JsonObject?> DescribeAsync(HttpClient http, JsonObject addOn, string folder, string? previousFolder, JsonArray? fetched, List<string>? names = null)
    {
        var key = Text(addOn, "key");
        if (!Key.IsMatch(key))
        {
            throw new SyncException($"The store names an add-on with the invalid key \"{key}\".");
        }

        var versions = ArrayOf(addOn, "versions").OfType<JsonObject>().ToList();
        if (versions.Count == 0)
        {
            return null;
        }

        // The catalogue lists an add-on's packages of one publisher key: the key of the newest version (the export's first)
        var signer = Text(versions[0], "signer").ToUpperInvariant();
        var described = new JsonObject();
        foreach (var version in versions)
        {
            var number = Text(version, "version");
            if (!string.Equals(Text(version, "signer"), signer, StringComparison.OrdinalIgnoreCase))
            {
                Annotate("notice", $"{key} {number} is signed with an older key than the add-on's newest version and stays out of the catalogue.");
                continue;
            }

            var name = Text(version, "fileName");
            var sha256 = Text(version, "sha256");
            var size = version["size"]?.GetValue<long>() ?? 0;
            if (!FileName.IsMatch(name) || !name.EndsWith(".nupkg", StringComparison.Ordinal) || !Sha256.IsMatch(sha256) || size is <= 0 or > MaxPackageBytes)
            {
                throw new SyncException($"The store describes {key} {number} with an invalid file name, SHA-256 or size.");
            }

            var target = Path.Combine(folder, name);
            if (!File.Exists(target) || !string.Equals(Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(target))), sha256, StringComparison.OrdinalIgnoreCase))
            {
                var bytes = await GetBytesAsync(http, $"api/catalogue/v1/packages/{sha256.ToLowerInvariant()}", size);
                if (bytes.LongLength != size || !string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), sha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new SyncException($"The package of {key} {number} differs from what the store describes (SHA-256 or size).");
                }

                Directory.CreateDirectory(folder);
                await File.WriteAllBytesAsync(target, bytes);
            }

            if (previousFolder is not null && version["catalogueSha256"] is JsonValue previousValue && previousValue.TryGetValue<string>(out var previousSha) && Sha256.IsMatch(previousSha)
                && !File.Exists(Path.Combine(previousFolder, name)))
            {
                try
                {
                    var previous = await GetBytesAsync(http, $"api/catalogue/v1/packages/{previousSha.ToLowerInvariant()}", MaxPackageBytes);
                    Directory.CreateDirectory(previousFolder);
                    await File.WriteAllBytesAsync(Path.Combine(previousFolder, name), previous);
                }
                catch (SyncException)
                {
                    // Not kept any more: countersigned anew
                }
            }

            names?.Add(name);
            var entry = new JsonObject { ["channel"] = Text(version, "channel"), ["released"] = Text(version, "released") };
            CopyText(version, entry, "releaseNotes");
            CopyText(version, entry, "releaseNotesUrl");
            described[number] = entry;
            fetched?.Add((JsonNode)new JsonObject { ["key"] = key, ["version"] = number });
        }

        if (described.Count == 0)
        {
            return null;
        }

        var publisher = addOn["publisher"]?.AsObject() ?? throw new SyncException($"The store names no publisher of {key}.");
        var item = new JsonObject
        {
            ["titles"] = addOn["titles"]?.DeepClone() ?? new JsonObject(),
            ["descriptions"] = addOn["descriptions"]?.DeepClone() ?? new JsonObject(),
            ["publisher"] = new JsonObject { ["name"] = Text(publisher, "name"), ["thumbprint"] = signer },
            ["versions"] = described,
        };
        if (addOn["categories"] is JsonArray { Count: > 0 } categories)
        {
            item["categories"] = categories.DeepClone();
        }

        CopyText(addOn, item, "helpUrl");
        return item;
    }

    /// <summary>
    /// S4: hands the store what it serves at /catalogue/ (the public index and every account's index with their signatures, and
    /// the package files it does not hold yet) and the signatures of the takeover statements.
    /// </summary>
    private static async Task<int> UploadAsync(Dictionary<string, string> options)
    {
        var store = Store(options);
        if (store is null)
        {
            return 0;
        }

        var site = options.GetValueOrDefault("site", "site");
        var privateFolder = options.GetValueOrDefault("private", "private");
        var indexes = new List<(string Audience, string Folder)> { ("", site) };
        var accounts = Path.Combine(privateFolder, "accounts");
        if (Directory.Exists(accounts))
        {
            foreach (var folder in Directory.GetDirectories(accounts).Order(StringComparer.Ordinal))
            {
                var account = Path.GetFileName(folder);
                if (AccountKey.IsMatch(account) && File.Exists(Path.Combine(folder, "site", "index.json")))
                {
                    indexes.Add((account, Path.Combine(folder, "site")));
                }
            }
        }

        using var http = await ClientAsync(store);
        var held = ArrayOf(await GetJsonAsync(http, "api/catalogue/v1/served-packages"), "sha256").Select(n => n!.GetValue<string>().ToUpperInvariant()).ToHashSet(StringComparer.Ordinal);
        var items = new JsonArray();
        var uploaded = 0;
        foreach (var (audience, folder) in indexes)
        {
            var indexFile = Path.Combine(folder, "index.json");
            var signatureFile = indexFile + ".p7s";
            if (!File.Exists(indexFile) || !File.Exists(signatureFile))
            {
                throw new SyncException($"{indexFile} or its signature is missing.");
            }

            var indexBytes = await File.ReadAllBytesAsync(indexFile);
            var index = JsonNode.Parse(indexBytes)?.AsObject() ?? throw new SyncException($"{indexFile} is empty.");
            foreach (var version in ArrayOf(index, "addOns").OfType<JsonObject>().SelectMany(a => ArrayOf(a, "versions").OfType<JsonObject>()))
            {
                var sha256 = Text(version, "sha256").ToUpperInvariant();
                if (held.Contains(sha256))
                {
                    continue;
                }

                var file = Path.Combine(folder, Text(version, "package").Replace('/', Path.DirectorySeparatorChar));
                using var content = new ByteArrayContent(await File.ReadAllBytesAsync(file));
                content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using var response = await http.PutAsync($"api/catalogue/v1/served-packages/{sha256.ToLowerInvariant()}", content);
                if (!response.IsSuccessStatusCode)
                {
                    throw new SyncException($"The store refused {Text(version, "package")} ({(int)response.StatusCode}): {Short(await response.Content.ReadAsStringAsync())}");
                }

                held.Add(sha256);
                uploaded++;
            }

            items.Add((JsonNode)new JsonObject
            {
                ["audience"] = audience, ["index"] = Convert.ToBase64String(indexBytes), ["signature"] = Convert.ToBase64String(await File.ReadAllBytesAsync(signatureFile)),
            });
        }

        using (var body = new StringContent(new JsonObject { ["indexes"] = items }.ToJsonString(), Encoding.UTF8, "application/json"))
        using (var response = await http.PostAsync("api/catalogue/v1/indexes", body))
        {
            var answer = await response.Content.ReadAsStringAsync();
            if (response.StatusCode == HttpStatusCode.Conflict && answer.Contains("index.older", StringComparison.Ordinal))
            {
                Annotate("notice", "The store serves newer indexes already; these are left out.");
            }
            else if (!response.IsSuccessStatusCode)
            {
                throw new SyncException($"The store refused the indexes ({(int)response.StatusCode}): {Short(answer)}");
            }
        }

        var signed = 0;
        var takeovers = Path.Combine(privateFolder, "takeovers");
        if (Directory.Exists(takeovers))
        {
            foreach (var signature in Directory.GetFiles(takeovers, "*.json.p7s").Order(StringComparer.Ordinal))
            {
                var id = Path.GetFileName(signature)[..^".json.p7s".Length];
                if (!Guid.TryParseExact(id, "D", out _))
                {
                    continue;
                }

                using var body = new StringContent(new JsonObject { ["signature"] = Convert.ToBase64String(await File.ReadAllBytesAsync(signature)) }.ToJsonString(), Encoding.UTF8, "application/json");
                using var response = await http.PostAsync($"api/catalogue/v1/takeovers/{id}", body);
                if (response.IsSuccessStatusCode)
                {
                    signed++;
                }
                else
                {
                    // A statement revoked or expired meanwhile is no reason to stop the catalogue
                    Annotate("warning", $"The store did not take the signature of takeover {id} ({(int)response.StatusCode}): {Short(await response.Content.ReadAsStringAsync())}");
                }
            }
        }

        Console.WriteLine($"Gave the store {items.Count} indexes, {uploaded} package files and {signed} signed takeover statements.");
        return 0;
    }

    private static async Task<int> ReportAsync(Dictionary<string, string> options)
    {
        var store = Store(options);
        if (store is null)
        {
            return 0;
        }

        var index = JsonNode.Parse(await File.ReadAllTextAsync(Required(options, "index")))?.AsObject() ?? throw new SyncException("The index is empty.");
        var statePath = Path.Combine(options.GetValueOrDefault("state", "store-state"), "versions.json");
        var fetched = File.Exists(statePath) ? JsonNode.Parse(await File.ReadAllTextAsync(statePath))?.AsArray() ?? new JsonArray() : new JsonArray();
        var wanted = fetched.OfType<JsonObject>().Select(v => (Text(v, "key"), Text(v, "version"))).ToHashSet();
        var versions = new JsonArray();
        foreach (var addOn in ArrayOf(index, "addOns").OfType<JsonObject>())
        {
            var key = Text(addOn, "key");
            foreach (var version in ArrayOf(addOn, "versions").OfType<JsonObject>())
            {
                if (wanted.Remove((key, Text(version, "version"))))
                {
                    versions.Add((JsonNode)new JsonObject
                    {
                        ["key"] = key, ["version"] = Text(version, "version"), ["sha256"] = Text(version, "sha256"), ["size"] = version["size"]?.GetValue<long>() ?? 0,
                    });
                }
            }
        }

        foreach (var (key, version) in wanted)
        {
            Annotate("warning", $"{key} {version} came from the store but is not in the index.");
        }

        var report = new JsonObject { ["generated"] = Text(index, "generated"), ["versions"] = versions };
        if (options.TryGetValue("catalogue-url", out var catalogueUrl) && catalogueUrl.Length > 0)
        {
            report["catalogueUrl"] = catalogueUrl;
        }

        using var http = await ClientAsync(store);
        using var content = new StringContent(report.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await http.PostAsync("api/catalogue/v1/published", content);
        var answer = await response.Content.ReadAsStringAsync();
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            Annotate("notice", "The store knows a newer catalogue already; this report is left out.");
            return 0;
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new SyncException($"The store refused the report ({(int)response.StatusCode}): {Short(answer)}");
        }

        Console.WriteLine($"Reported {versions.Count} versions of the store: {Short(answer)}");
        return 0;
    }

    private static Uri? Store(Dictionary<string, string> options)
    {
        var text = options.GetValueOrDefault("store") ?? Environment.GetEnvironmentVariable("STORE_URL");
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        if (!Uri.TryCreate(text.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var store)
            || (store.Scheme != Uri.UriSchemeHttps && !(store.Scheme == Uri.UriSchemeHttp && store.IsLoopback)))
        {
            throw new SyncException("The store's address is an https address (http only on this computer).");
        }

        return store;
    }

    private static async Task<HttpClient> ClientAsync(Uri store)
    {
        var token = Environment.GetEnvironmentVariable("STORE_TOKEN");
        if (string.IsNullOrWhiteSpace(token))
        {
            token = await WorkflowTokenAsync();
        }

        var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = store, Timeout = TimeSpan.FromMinutes(5) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("CreativeERP-store-sync", "1"));
        return http;
    }

    /// <summary>The GitHub Actions OIDC token for the audience STORE_AUDIENCE (the job needs permissions id-token: write).</summary>
    private static async Task<string> WorkflowTokenAsync()
    {
        var address = Environment.GetEnvironmentVariable("ACTIONS_ID_TOKEN_REQUEST_URL");
        var requestToken = Environment.GetEnvironmentVariable("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
        var audience = Environment.GetEnvironmentVariable("STORE_AUDIENCE");
        if (string.IsNullOrWhiteSpace(address) || string.IsNullOrWhiteSpace(requestToken))
        {
            throw new SyncException("No OIDC token can be requested: the job needs permissions id-token: write (or STORE_TOKEN is set).");
        }

        if (string.IsNullOrWhiteSpace(audience))
        {
            throw new SyncException("The variable STORE_AUDIENCE (the store's Catalogue:Audience) is missing.");
        }

        using var http = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{address}&audience={Uri.EscapeDataString(audience)}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", requestToken);
        using var response = await http.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            throw new SyncException($"GitHub gave no OIDC token ({(int)response.StatusCode}).");
        }

        var token = JsonNode.Parse(await response.Content.ReadAsStringAsync())?["value"]?.GetValue<string>();
        if (string.IsNullOrEmpty(token))
        {
            throw new SyncException("GitHub's answer holds no OIDC token.");
        }

        if (InActions)
        {
            Console.WriteLine($"::add-mask::{token}");
        }

        return token;
    }

    private static async Task<JsonObject> GetJsonAsync(HttpClient http, string path)
    {
        using var response = await http.GetAsync(path);
        var text = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            throw new SyncException($"GET {path} answered {(int)response.StatusCode}: {Short(text)}");
        }

        return JsonNode.Parse(text)?.AsObject() ?? throw new SyncException($"GET {path} answered no JSON object.");
    }

    private static async Task<byte[]> GetBytesAsync(HttpClient http, string path, long size)
    {
        using var response = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead);
        if (!response.IsSuccessStatusCode)
        {
            throw new SyncException($"GET {path} answered {(int)response.StatusCode}.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync();
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk)) > 0)
        {
            if (buffer.Length + read > size)
            {
                throw new SyncException($"GET {path} sends more than the {size} bytes described.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static async Task WriteAsync(string path, JsonNode node)
    {
        if (Path.GetDirectoryName(Path.GetFullPath(path)) is { } folder)
        {
            Directory.CreateDirectory(folder);
        }

        await File.WriteAllTextAsync(path, node.ToJsonString(Indented) + "\n", new UTF8Encoding(false));
    }

    private static JsonObject ObjectOf(JsonObject parent, string name)
    {
        if (parent[name] is JsonObject existing)
        {
            return existing;
        }

        var created = new JsonObject();
        parent[name] = created;
        return created;
    }

    private static JsonArray ArrayOf(JsonObject parent, string name)
    {
        if (parent[name] is JsonArray existing)
        {
            return existing;
        }

        var created = new JsonArray();
        parent[name] = created;
        return created;
    }

    private static string Text(JsonObject node, string name) =>
        node[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text : throw new SyncException($"A field {name} is missing in the store's answer.");

    private static void CopyText(JsonObject from, JsonObject to, string name)
    {
        if (from[name] is JsonValue value && value.TryGetValue<string>(out var text) && !string.IsNullOrWhiteSpace(text))
        {
            to[name] = text;
        }
    }

    private static string Required(Dictionary<string, string> options, string name) =>
        options.TryGetValue(name, out var value) && value.Length > 0 ? value : throw new SyncException($"The option --{name} is missing.");

    private static Dictionary<string, string> Options(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
            {
                throw new ArgumentException($"The argument {args[i]} is no option with a value.");
            }

            options[args[i][2..]] = args[++i];
        }

        return options;
    }

    private static string Short(string text) => text.Length > 500 ? text[..500] + "…" : text;

    private static void Annotate(string level, string message) =>
        (level == "error" ? Console.Error : Console.Out).WriteLine(InActions ? $"::{level}::{message.Replace("\n", " ", StringComparison.Ordinal)}" : $"{level}: {message}");

    private sealed class SyncException(string message) : Exception(message);
}
