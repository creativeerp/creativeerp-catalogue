# CreativeERP add-on catalogue

This repository publishes the add-on catalogue of CreativeERP on GitHub Pages: a signed index of add-ons with their
versions, and the signed packages. CreativeERP reads it through an outgoing connection of the type **Add-on catalogue**
(Administration → Outgoing connections) and shows it on the **Store** tab of Administration → Add-ons. Nothing installs
from the Store yet: an administrator downloads a package and puts it into the add-ons folder.

GitHub Pages holds only what the workflow builds: `index.json`, `index.json.p7s` (the detached CMS signature of the
index's exact bytes, made with the CreativeERP publisher key in Azure Key Vault), `packages/`, and since step 25.5
`revocations.zip` (the signed revocation list production systems import, only when something is revoked) and `key-changes/`
(signed key changes of publishers). The format and the checks
CreativeERP makes are in CreativeERP's `docs/dev/addons.md`, sections "The catalogue and the Store tab (step 25.2)" and "Trust
and licences (step 25.5)".

## Files

- `catalogue.json`: the catalogue's name, the version of the signing tool (`kitVersion`), the publisher with the SHA-256
  fingerprint of its certificate, the repositories whose GitHub releases hold the packages (`releases`), and per add-on key
  the titles and descriptions per language (English required), categories, an icon path and a help address, and per version
  the channel (`stable` or `beta`; a prerelease version is always beta), the release date and the release notes (text or
  `releaseNotesUrl`). Versions not described here are taken from their packages with today's date; a key described here
  without a valid package stops the build. `revoked` lists versions the publisher takes back, with a reason and a
  `severity` (`security`: an installed copy is refused at the next start; `other`, the default: a warning): CreativeERP shows
  them as revoked and never offers them. Step 25.5: `revokedCertificates` (`thumbprint` SHA-256, optional `from` instant,
  `severity`, `reason`: a leaked key, all its signatures or those from `from` on), `revokedPackages` (`sha256` of the package
  file, optional `key` and `version`, `severity`, `reason`) and `keyChanges` (paths `key-changes/<name>.zip` of key changes
  written with `creativeerp-addon-sign key-change`, signed by the old key). An add-on described with its own `publisher`
  (another key than the catalogue's) needs the catalogue's countersignature on its packages; the workflow adds it.
- `.github/workflows/publish.yml`: runs on every push to `main`, by hand on `main` and every day at 04:23 UTC (which also
  picks up new releases). It downloads the `.nupkg` assets of every release of the repositories in `releases`, signs the
  unsigned ones of this repository with the Key Vault certificate and writes them back to their release (so a version is
  signed once), checks the packages of other repositories (they are signed by their own CI) and countersigns those of
  other publishers with `countersign` (step 25.5; the package published last time is downloaded from the Pages address and
  kept when content and author signature are the same, so its hash stays), writes `index.json` with
  `creativeerp-addon-sign catalogue` (which checks every signature, countersignature, manifest, version and SHA-256), signs
  it with `sign-file`, checks it with `verify-file`, signs the revocation list `revocations.json` the catalogue wrote into
  `revocations.zip` with `sign-document` and checks it with `verify-document`, checks the key changes with
  `verify-key-change` and deploys the site to GitHub Pages.
- `nuget.config`: the signing tool and the validator come from the organisation's package feed on GitHub Packages.
- `store-sync.cs`: brings the add-ons of CreativeERP's add-on store into the catalogue (see *The add-on store* below).

## Adding a version

1. Pack the add-on (`dotnet pack …`; for the add-ons kept in CreativeERP's repository: `python tools/catalogue/build_packages.py <folder>` there).
2. Upload the `.nupkg` as an asset of a release of this repository (`gh release create packages-2027-01-15 <files> --repo creativeerp/creativeerp-catalogue`),
   or release it in the add-on's own repository named in `releases`.
3. Describe the version in `catalogue.json` (release notes, channel) and push, or run the workflow by hand on `main`.

## Setup (once)

1. Create the public repository `creativeerp/creativeerp-catalogue` and copy these files into it.
2. Settings → Pages → Build and deployment → Source: **GitHub Actions**.
3. In the Azure app registration that signs the add-ons, add a federated credential: organisation `creativeerp`, repository
   `creativeerp-catalogue`, entity type **Branch**, branch `main`. Repositories created since mid-July 2026 send GitHub's
   immutable subject with the IDs of organisation and repository, `repo:creativeerp@<organisation ID>/creativeerp-catalogue@<repository ID>:ref:refs/heads/main`
   (IDs: `gh api repos/creativeerp/creativeerp-catalogue --jq '.owner.id, .id'`); enter that subject (scenario **Other issuer**,
   issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`) when the portal proposes the form
   without IDs. A login refused with AADSTS700213 names the subject GitHub sent.
   The deploy job uses the environment `github-pages` but never signs, so it needs no credential.
4. Repository variables (Settings → Secrets and variables → Actions → Variables): `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
   `AZURE_SUBSCRIPTION_ID`, `KEY_VAULT_URL`, `SIGNING_CERTIFICATE`, `SIGNING_THUMBPRINT` (the same values as in the add-on repositories),
   optional `CATALOGUE_URL` (the address the countersignatures name; empty: `https://<owner>.github.io/<repository>/`).
5. Repository secret `KIT_FEED_TOKEN` (classic token with `read:packages`), and `RELEASES_TOKEN` only when `releases` names
   private repositories.
6. Run the workflow by hand on `main`, then in CreativeERP create the outgoing connection of the type Add-on catalogue with
   the Pages address (e.g. `https://creativeerp.github.io/creativeerp-catalogue/`) and press **Read the catalogue now** on
   the Store tab.

GitHub disables scheduled workflows of a repository without activity for 60 days; a push or a run by hand starts them again.

## In CreativeERP's repository

`tools/catalogue/` of CreativeERP holds this template: copy `README.md`, `catalogue.json`, `nuget.config`, `.gitignore`
and `.github/` into the catalogue repository. `check_template.py` checks the workflow (YAML, the variables and secrets of
the add-on repositories) and `catalogue.json`; `build_packages.py <folder>` checks the template and packs the add-ons of the
first catalogue (Bambu Lab and Sample, unsigned) and prints the command that uploads them as a release.

## Validation (step 25.6)

The store publishes no package it has not validated: every package that is new to the catalogue is checked with the kit's
validator `creativeerp-addon-validate` (CreativeERP's `docs/dev/addons.md`, section "Validating an add-on") before the
workflow signs or countersigns it. A package of this repository is validated unsigned (`--unsigned-ok`) before
`sign`, one of another publisher signed before `countersign`; both against nuget.org's advisories (`--advisories online`).
An error stops the catalogue (nothing is deployed), warnings do not; the report goes to the run's summary. Packages
published before are not validated again, so a new advisory never takes the catalogue down: revoke such a version in
`catalogue.json`. The validator is installed at `kitVersion`; a kit before 0.25.6 has none, and the workflow notes that it
skips the check. The add-on repositories validate their packages in their own CI (before and after signing) as well.

The store website will run the same checks on uploads through the library `CreativeERP.AddOns.Validation` (a package of the
kit beside the tool), which reads a package without loading or running any of its code.

## Revoking and changing keys (step 25.5)

- **Revoke** a version, a certificate or a package file in `catalogue.json` and push: the index carries the revocation at
  once (test systems read it with the catalogue), and `revocations.zip` on the Pages address is the file production systems
  import under Administration → Add-ons → Revocations. Only the catalogue's key revokes for other publishers; a publisher may
  revoke its own certificate with a list it signs itself (`sign-document`).
- **Change the catalogue's key**: write the statement with the old key, `creativeerp-addon-sign key-change new.cer --publisher
  "CreativeERP" --valid-from 2027-03-01T00:00:00Z [--old-key-ends …] --key-vault-url … --certificate <old> --output
  key-changes/2027.zip`, name it in `keyChanges` and push. Each installation's administrator accepts it under Key changes of
  publishers; the old key stays trusted for signatures made before `--old-key-ends`.
- **Licences** are issued by the add-on's publisher, not by the catalogue: `creativeerp-addon-sign licence <licence ID> --add-on
  <KEY> --installation <installation ID> --licensee <name> --features <A,B> --valid-until <date>` with the publisher's key.

## The add-on store

The workflow also publishes the add-ons of CreativeERP's add-on store, where other publishers upload their signed packages
(repository `creativeerp/creativeerp-store`, its `deploy/catalogue/README.md`). The store holds no signing key; this
workflow signs as before.

- **Before signing**, `store-sync.cs` (a .NET file-based app with only the base library) signs in to the store with the
  job's OIDC token, fetches the store's published add-ons, revocations and key changes, and merges them into
  `catalogue.merged.json`, from which the index is built. The store's packages are countersigned like those of other
  publishers.
- **Private versions**: per account the store names, the workflow builds and signs an index of its own, and it signs the
  installation ID takeover statements the store asks for. These go back to the store, which serves them at its own
  `/catalogue/` address to installations with a store token. None of them reaches GitHub Pages.
- **After deploying**, the workflow reports to the store which of its versions the catalogue lists.
- The store asks for a run with a `repository_dispatch` of the type `store-changed`; the daily schedule picks up the rest.
- **Variables**: `STORE_URL` (the store's https address) and `STORE_AUDIENCE` (the audience the store expects). No secret is
  needed: the store accepts the OIDC token of this repository's branch `main`, and the Azure login does not change.
- **Without `STORE_URL`** the workflow builds exactly the catalogue it built before: `catalogue.merged.json` equals
  `catalogue.json`, and the store's steps are skipped. Set it only once the store answers: from then on a run that cannot
  reach the store stops before signing, and GitHub Pages keeps serving the last catalogue.
- A key described in `catalogue.json` and also published in the store stops the run: each key belongs to one place.
- `.gitignore` lists what `store-sync.cs` writes in the workspace (`catalogue.merged.json`, `store-state/`, `private/`,
  `previous/`, `key-changes/store-*.zip`).

### CreativeERP's own add-ons: signing for the store

CreativeERP's own add-ons go through the store like any publisher's: the store's account `creativeerp` publishes them,
signed with the CreativeERP certificate in Azure Key Vault, the key this catalogue signs with. The workflow **Sign for the
store** (`.github/workflows/sign-for-store.yml`, started by hand on `main`) signs them where the key is; it uses the
federated credential, the secret and the variables of the workflow *Publish*, and nothing changes in Azure.

1. Create a **draft** release with the unsigned packages:
   `gh release create store-2027-01-15 --draft --title "For the store 2027-01-15" --repo creativeerp/creativeerp-catalogue <files>`.
2. Actions → **Sign for the store** → Run workflow on `main`, with the release's tag. Every unsigned package is validated
   as the store validates an upload (`--strict`), signed and written back to the draft release; the run's summary shows
   the reports and the SHA-256 of each signed package.
3. Download the signed packages and upload them on the store's website in the account `creativeerp`.
4. Leave the release a draft, or delete it. The workflow *Publish* leaves drafts out; the packages reach the catalogue
   from the store, and a package signed by the catalogue's own key is listed as it is, without a countersignature. A
   **published** release would put them into the catalogue a second time and stop the run, so the workflow refuses a
   release that is no draft.

The same workflow signs the **proof of possession** the store asks for when the certificate is registered in the
account: attach the file `challenge-<…>.txt` downloaded from the store, unchanged, to a draft release and run the
workflow; it adds `challenge-<…>.txt.p7s`. Only a file with exactly the five lines of the store's challenge is signed.

Once an add-on is published through the store, its key leaves `catalogue.json` and the releases that held its packages
become drafts: each key belongs to one place.
