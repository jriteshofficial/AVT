# AVT update

## Start a separate local instance

The source package contains the updated Rust server, web assets and a Windows x64 build. The original installation and its database are separate. This release does not migrate a live database. Keep an encrypted backup and its matching keys before any migration.

Windows Application Control refused to launch the new unsigned binary on the build computer. Leave application control in place. Use a trusted, approved build or the local Docker option below. The Linux server and Edge UI were tested together. The included Windows binary was cross-compiled with the GNU target and has no end-to-end Windows runtime certification.

From the extracted project folder, with Docker Desktop running, execute

```powershell
docker compose -f compose.local.yml up --build
```

Open [localhost on port 18080](http://localhost:18080). The initial build needs access to package registries. In another terminal in the same directory, the following command reads the first-run setup code from the private volume. Keep this code private.

```powershell
docker compose -f compose.local.yml exec dashboard cat /data/.setup_code
```

To stop this instance while retaining its local data, run

```powershell
docker compose -f compose.local.yml down
```

The local configuration uses a separate named volume, binds only to this machine and disables the automatic simulator. Container host metrics describe the container environment. The local address will not receive public Twilio callbacks. For a shared installation configure a trusted HTTPS service address and AVT_PUBLIC_URL. The Caddy file is a site-specific example. Adjust the domain and authentication configuration before deployment.

On systems that approve the Windows build, extract the entire Windows package to a new folder and run avt.exe with the adjacent web folder intact. Follow its console address. The separate Windows package is for a fresh install.

## Verify the setup

1. Create the first administrator using the setup code. Sign in, scan the authenticator QR, then enter the six-digit code and keep the recovery codes offline. The QR is generated in the browser. Manual entry is available below the QR.
2. Set up mail in **System Settings → Keys, backups and e-mail → E-mail**. Configure SMTP, SendGrid or Resend and the correct sender. With an active provider the server queues the owner link on setup. Otherwise configure delivery, then request a verification link in **My account**. In outbox mode AVT stores messages locally. The owner link expires after 24 hours. Older administrator accounts can request a fresh link. Verification is required for email password reset.
3. Leave sample data unchecked to see recorded activity. Select the dashboard time range. **Incident atlas** reports approximate IP locations from existing lookups or the offline location database. It groups up to 60 locations from the latest 300 incidents in the period. The unlocated count measures address occurrences. A location cannot identify a person or prove an attack origin. **Show samples** is optional. Drag to rotate or pan. Use plus, minus or Reset. Select a marker or its list entry for the underlying incident.
4. Open the topology sandbox, select **Cable**, then choose two devices with free ports on the diagram or in the endpoint list. Escape cancels the preview. Simulated cables affect only the sandbox.
5. In **Settings → AI & avatar** select the AI provider. Use **Voice & wake word** for speech. Changing an endpoint or provider clears incompatible saved connection details. Choose the model and preview a supported voice. A preview may incur a provider charge. A library demo is a recording. Speech model and speaker identity are separate choices. Models sharing a speaker can sound similar. Custom endpoints require their own supported IDs.
6. With the microphone enabled, say the assistant name. Browser mode cues on an interim name match and answers locally for a name-only wake. Alerts are serialized and duplicate pending messages are coalesced. At most 24 queued readings are kept. User speech cancels a reading, pending readings and stale replies. Alert records remain available in the app. Background noise and device echo can affect interruption. The microphone control remains visible. Browser speech recognition can require an online service.
7. In **Phone & on-call**, set up a reachable phone address. Pair from **Connected phones** using the address QR and the separate one-time code. The phone and browser must reach the same AVT installation. Use HTTPS. Telegram bot delivery uses chat messages. Start the bot chat, save a named contact with its chat ID, then send a test only to an authorized recipient. Live phone calls use Twilio with an account SID, token, calling number and public HTTPS origin. Use international numbers. Check the signed callback paths and recent escalation history. No real message or call was placed during development.

## Research and design

**Source loss rehearsal** in Threat Hunt answers a practical question. If one feed stops reporting, which of the hosts, addresses and incident references in this search would disappear? Choose a source and the graph redraws the missing links with dashed paths. The inspection list includes the latest matching record for each entity. It uses up to 300 returned hits. Sources are grouped by record type and producer name, with incident records grouped together. A shared producer or copied event can make feeds dependent. Counts measure presence in this result only. They are not a risk probability or proof of independent corroboration.

**Sensor continuity** on the dashboard uses the server's reporting-gap data to show which feeds are quiet or learning. These features combine concepts from [Microsoft Sentinel connector health](https://learn.microsoft.com/en-in/azure/sentinel/monitor-data-connector-health), [MITRE data components](https://attack.mitre.org/datacomponents/) and [USENIX research on usable provenance](https://www.usenix.org/publications/loginonline/toward-practical-and-usable-provenance-based-intrusion-detection-systems). The review did not establish that this combination is a world first.

The map uses [Natural Earth 1:110m land polygons](https://www.naturalearthdata.com/downloads/110m-physical-vectors/110m-land/) under its [public-domain terms](https://www.naturalearthdata.com/about/terms-of-use/). Geographical data is bundled locally. QR generation uses the vendored qrcode-generator library and its included MIT notice.

The integration design follows the [Telegram Bot API](https://core.telegram.org/bots/api#sendvoice), [Twilio webhook retrieval guidance](https://www.twilio.com/docs/api/errors/11200), [Twilio XML parsing guidance](https://www.twilio.com/docs/api/errors/12100), [OpenAI speech documentation](https://developers.openai.com/api/docs/guides/text-to-speech/) and [browser interim speech results](https://developer.mozilla.org/en-US/docs/Web/API/SpeechRecognition/interimResults).

## Verification scope

The automated browser run visited 44 menu pages on a disposable account, checked the settings search and category changes, decoded the authenticator QR, and confirmed MFA. Targeted cases covered a mobile viewport, atlas filtering and switching, a new cable, source loss, speaker selection and synthetic speech interruption. Rust integration tests exercise the mail queue through a local Resend-compatible receiver and the speech payload through a local receiver. Run `cargo test --locked` to repeat the Rust tests.

No production credentials, real phone, paid voice service, external mail delivery, live microphone latency or public proxy deployment were tested. This was an engineering review and a targeted redesign. It does not certify all operational workflows or guarantee security.

Do not redistribute earlier copies of the project archive containing local key files. If such an archive left your control, replace the ingest key and rotate affected encryption keys and stored credentials using your installation's key-management and backup procedures. Preserve necessary decryption material for existing data.
