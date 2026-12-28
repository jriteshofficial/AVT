# How to test a system with AVT

Only test systems you own, or have clear permission to test.

**What AVT is:** a watcher. It checks which doors a machine leaves open, reads its logs for signs of an attack, and examines suspicious files. It does not break into anything, and it does not look for unpatched software the way a tool like Nessus does.

## Get in (once)

1. Deploy AVT on a host you control and open the URL configured for your deployment. If you use an access gateway, configure its credentials yourself.
2. On first start, use the one-time account setup link printed in the AVT logs. It expires within 24 hours; restart your own AVT service to generate another.
3. Create your account with a password of your own, then set up two-step sign-in with an authenticator app. Save the recovery codes.
4. On the welcome page choose **My real network** and tick **Actively check devices (ping)**. The port check needs it.

## Test 1: which doors are open? (2 minutes)

1. **Network Intelligence > Devices > Add a device.** Give it a name, for example `my-server`, and its address.
2. In the list below, click **Details**, then **Check open ports**.
3. AVT tries 21 common ports and marks risky ones, such as Telnet, VNC or Remote Desktop.

For every open port ask: do I need this, and must it be reachable from here? Close what you don't need, then check again.

AVT can check only networks reachable from the host where you deployed it. It sees what that host can reach: a port that is closed there can still be open somewhere else.

## Test 2: would AVT notice an attack? (5 minutes)

**Without touching the machine:** go to **Detection Lab**, choose a drill such as *Password guessing then login*, pick your device and click **Run drill**. The scoreboard shows how fast AVT noticed. If it says "not detected yet", an older incident of the same kind is still open on that device: resolve it and run the drill again. The attack lines are made up, so this tests AVT, not your machine.

**With real logs from a Linux machine:**

1. Copy `deploy/send-logs.sh` to it. Create `~/.avt-send` there with these two lines, then run `chmod 600 ~/.avt-send`:

   ```
   user = "avt:THE GATE PASSWORD"
   header = "X-Ingest-Key: THE INGEST KEY"
   ```

   Get the ingest key from your own deployment's data volume (for Docker, `docker exec avt cat /data/.ingest_key`). Keep it private.
2. Start it with the device's name in AVT: `./send-logs.sh my-server`
3. From another computer, try to sign in with a made-up name, six times within a minute: `ssh nobody-here@THE-ADDRESS`. Any password will do.
4. Open **Incidents**. *Brute-force login attempts* should be there, with the log lines, what it means and what to do.

If the machine runs a tool like fail2ban, it may lock out the computer you test from for a while. That means its own defence works.

Anyone who can read `~/.avt-send` has your gate password, so only put it on machines you trust, and delete it when you are done.

## Test 3: is this file, e-mail or capture bad?

**Threat Hunt > Analyze**, then drop it in:

- **Phishing e-mail:** in Gmail, *Show original > Download*. AVT checks the sender and where the links really go.
- **Suspicious file:** AVT reads it without running it.
- **Packet capture:** a `.pcap` from Wireshark. AVT looks for port scans and odd connections.

"Nothing found" is not proof that something is safe.

## Good to know

- **Scan Explorer** checks AVT itself, not your systems.
- **Isolate** and **Block** only change AVT's own list here. They do not cut a machine off.
- **Scan now** and **Deep scan** only see the box's container network, so add your devices by hand. Unknown devices at `172.19.x.x` are your own other containers.
- After a test, open the incident and click **Mark resolved**. Open incidents pull your score down.
- Lost your password or phone: on your own host, run `docker exec avt /app/avt --recover-admin YOUR-USERNAME`.
- Update AVT after changing it: `deploy/deploy.sh`. Your data stays.
- Take it offline by stopping the AVT service or container on your host.
