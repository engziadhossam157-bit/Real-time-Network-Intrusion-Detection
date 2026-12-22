# Real-Time Network Intrusion Detection (web app)

This app watches network traffic live, groups packets into flows, and uses a machine learning model trained on CICIDS2017 to label each flow as normal traffic or an attack type (DoS, DDoS, PortScan, BruteForce, WebAttack, Bot). A simple rule next to the model catches floods. Attacks show up live on a dashboard in your browser, with the time it took to detect them.

The model is already trained and included in the `model` folder, so you do not need to download the dataset or train anything to run the app.

It has three modes:

| Mode | What it does | When to use it |
|---|---|---|
| Live capture | Captures real packets from a network card | The real demo |
| Replay a .pcap file | Plays a saved capture as if it were live | Testing at home, or a backup if live capture fails on presentation day |
| Demo | Replays labelled CICIDS2017 test flows and shows if each answer was right | Showing the model when there is no lab network |

## Folder layout

```
nids-app/
  app.py                the web app (Flask)
  train.py              trains the model on CICIDS2017 (optional, already done)
  nids/features.py      turns packets into flows and flows into features
  nids/engine.py        capture, classification, the flood rule and statistics
  nids/network.py       finds the networks the laptop is connected to
  nids/wifi.py          lists the Wi-Fi networks around and checks their security
  share.bat             shares the dashboard on the internet with a password
  render.yaml           settings for the always-on online demo on Render
  requirements-server.txt  the packages the online demo needs
  build_web.py          makes the browser version in web/ (for Vercel)
  web/                  the browser version: nids.js, browser-api.js, the model and samples
  vercel.json           tells Vercel to serve the web folder
  templates/index.html  the dashboard
  model/                the trained model, meta.json, report.txt, demo_flows.csv
  samples/lab_attacks.pcap  a real capture: normal web traffic, an nmap scan and an hping3 SYN flood
  data/                 only needed if you train again
```

## Setup on Windows (once)

1. Install Python 3.12 or 3.13 from python.org. Tick "Add Python to PATH" in the installer.
2. Install Npcap from https://npcap.com. In the installer, tick "Install Npcap in WinPcap API-compatible Mode". Scapy needs it to capture packets on Windows.
3. Open Command Prompt in the `nids-app` folder and run:
   ```
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   ```
   Keep `scikit-learn==1.9.1` as it is in requirements.txt. The included model was saved with that version.

## Run the app

Run `run.bat`. It asks for Administrator rights, because capturing packets on Windows needs them. Then the dashboard opens at http://127.0.0.1:5000.

Quick check that everything works: choose "Replay a .pcap file", enter the full path of `samples\lab_attacks.pcap`, and press Start. In about a minute you should see PortScan alerts from the model and "Flood (rule)" alerts from the rule.

## Works on any network

In Live capture, leave the interface on **Automatic: every connected network**. The app then watches every network the laptop is connected to at the same time, such as Wi-Fi, an Ethernet cable and the VirtualBox host-only network. Every 5 seconds it checks again: when you join another Wi-Fi, plug in a cable or a network goes away, it starts or stops watching that network on its own, with no restart. The dashboard shows the networks it is watching: the Wi-Fi name (or the name Windows gave a cabled network), the adapter, the laptop's address and the subnet, for example `Wi-Fi MyHomeWiFi (Wi-Fi 3, 192.168.1.32, network 192.168.1.0/24)`.

Adapters with no address, or only a `169.254.x.x` address, are skipped: Windows gives that address to an adapter that is unplugged or got no address from the network. Windows can also keep an old default route for an unplugged adapter, so the app does not trust "the default interface" and looks at the addresses itself (`nids/network.py`).

You can still pick one interface by hand. The list shows the connected ones first.

What the laptop can see depends on the network, not on the app:

- On Wi-Fi and on normal switched networks, the laptop only sees traffic to and from itself, plus broadcasts. So it detects attacks aimed at this laptop, from any device on the network.
- To watch traffic between other devices, connect the laptop to a switch "mirror" (SPAN) port, or run the app on the machine that routes the traffic.

## Put it online

There are three ways, and you can use more than one.

| Way | Live capture and Wi-Fi list | Always on | Where the model runs |
|---|---|---|---|
| 1. `share.bat` | Yes | Only while the laptop runs it | On your laptop |
| 2. Render | No | Yes (sleeps when nobody visits) | On Render's server |
| 3. Vercel | No | Yes, and fast | In the visitor's browser |

### 1. A link to your laptop (everything works)

Run `share.bat`. The first time, it downloads `cloudflared` (Cloudflare Tunnel, free, no account needed) from Cloudflare's GitHub page and checks its signature. It asks you to choose a password, starts the app, and prints a link like `https://something.trycloudflare.com`. Anyone with the link and the password can open the dashboard from anywhere. Live capture and the Wi-Fi list work, because the app still runs on your laptop.

- The link works only while the `share.bat` window is open, and it changes every time you run it.
- The browser asks for a username and a password: type anything as the username, and your password.
- Everyone who opens the link sees the same dashboard and can press Start and Stop.

### 2. An online demo that is always on (Demo and the sample capture)

The repository has a `render.yaml` for [Render](https://render.com)'s free plan. Sign in to Render with GitHub, choose New > Blueprint, pick this repository and press Apply. After a few minutes you get a link like `https://nids-demo.onrender.com`.

The online demo starts in Demo mode and can replay the sample capture in `samples`. Live capture and the Wi-Fi list are turned off there (`NIDS_PUBLIC=1`): a server only sees its own traffic, and it has no Wi-Fi. On the free plan the site sleeps after 15 minutes without visitors, so the first visit after that takes about a minute to load.

To add a password to the online demo too, add an environment variable `NIDS_PASSWORD` in the Render dashboard.

### 3. The browser version on Vercel (the model runs in the visitor's browser)

Vercel cannot keep a Python program running between requests, and this app needs that. So the `web` folder holds a version that needs no server at all: `web/nids.js` is a JavaScript copy of `nids/features.py` and the engine, and it runs the same trained Random Forest in the browser. Visitors can run the Demo, replay the sample capture, or open their own `.pcap` or `.pcapng` file, which is analysed in the page and never uploaded anywhere.

To publish it: sign in to [Vercel](https://vercel.com) with GitHub, choose Add New > Project, import this repository and press Deploy. `vercel.json` already tells Vercel to serve the `web` folder, with nothing to install or build. Every push to GitHub updates the site.

It gives the same answers as the Python app. We checked it against Python on the 2,430 demo flows and on the sample capture (as .pcap and as .pcapng): the same 1,881 flows, the same 29 features for each, the same label for every flow, and the same flood alerts. The model file is about 3 MB.

`build_web.py` makes the `web` folder from the trained model, the demo flows, the samples and `templates/index.html`. Run `python build_web.py` again after training a new model or changing the dashboard, and commit the `web` folder. To try it on your computer: `python -m http.server 8090 --directory web`, then open http://127.0.0.1:8090.

## Wi-Fi networks around you

The bottom panel lists the Wi-Fi networks the laptop can hear, refreshed every 10 seconds, with their security, signal, channel and number of access points. It works in every mode, even when nothing is being captured.

It cannot read the traffic of these networks: they are encrypted, most laptop Wi-Fi cards have no monitor mode, and reading other people's traffic without permission is against the law. It reads each access point's security from its beacon and warns about:

| Warning | What it means |
|---|---|
| Possible evil twin | An access point uses the name of the network you are connected to, but with different security (usually none). A classic trick to make devices join a fake network. |
| Same name, different security | The same for any other network name. |
| Open network | No password: anyone nearby can read its traffic. |
| WEP or WPA (old) | Broken security: the password can be cracked in minutes. |

Two access points of the same router (its 2.4 GHz and 5 GHz radios) are not flagged. It uses the Windows WLAN API (`nids/wifi.py`), so it works in any Windows language. On Windows 11, turn on Location (Settings > Privacy > Location) if the list stays empty.

## The model and its results

Trained on the CICIDS2017 CSV files (MachineLearningCSV.zip, 2,830,743 flows). Full numbers are in `model/report.txt`.

- Labels grouped into 7 classes. Infiltration and Heartbleed dropped (too few rows).
- 638,347 duplicate rows removed. 400,000 benign rows kept so it fits in memory.
- Split 70% train, 15% validation, 15% test, before any balancing.
- Random Forest (150 trees) and XGBoost trained. Random Forest won on validation (macro-F1 0.9715 vs 0.9706) and was tested once on the test set.

| Class | Precision | Recall | F1 |
|---|---|---|---|
| Benign | 0.9975 | 0.9986 | 0.9980 |
| Bot | 0.8673 | 0.7870 | 0.8252 |
| BruteForce | 0.9971 | 0.9883 | 0.9927 |
| DDoS | 0.9999 | 0.9993 | 0.9996 |
| DoS | 0.9983 | 0.9978 | 0.9981 |
| PortScan | 0.9696 | 0.9795 | 0.9745 |
| WebAttack | 0.9710 | 0.9377 | 0.9540 |
| **Accuracy 99.77%, macro-F1 0.9632** | | | |

Prediction takes about 0.005 ms per flow.

### Three things we changed to make live detection work

1. **Destination Port is left out**, so the model cannot learn "port 80 means attack".
2. **The six TCP flag-count columns are left out.** In CICIDS2017 they are wrong: a port scan probe, which is SYN then RST, is stored as SYN 0, RST 0, PSH 1. This is a known bug in the tool that built the dataset (CICFlowMeter). With them, the model never recognised a real nmap scan.
3. **Ethernet padding is counted as data**, like the dataset does. Short frames are padded to the 60-byte Ethernet minimum, and the dataset counted those padding bytes as payload (a RST shows 6 bytes). The app adds the same padding, so its numbers match.

Removing duplicates also showed that only 1,958 of about 159,000 PortScan rows are unique once the port is removed. Almost every scan probe looks exactly the same.

### The flood rule

We tested the trained model with real attack tools. It caught nmap port scans, but it missed floods from hping3 (SYN flood), ab (HTTP flood) and slowloris. CICIDS2017 has no SYN flood, and its DoS attacks were recorded on a different network with different timing. This is the gap that papers 9 and 10 of our literature review describe.

So the app also runs a fixed rule, the way Snort works: if one machine sends more than 150 new TCP connections (SYN packets) per second to another machine, on fewer than 30 different ports, it raises a "Flood (rule)" alert. Many different ports means a scan, which the model handles. You can change the numbers in `FloodRule` in `nids/engine.py`.

## The lab demo (live mode)

Only attack machines you own, inside your own network.

1. In VirtualBox, give your Kali VM a "Host-only Adapter" network. Your Windows PC is then usually `192.168.56.1`.
2. On Windows, start a small web server as a target: `python -m http.server 8080`
3. In the app choose Live capture, leave the interface on Automatic, and press Start. Check that the "Watching" line lists the VirtualBox host-only network (`192.168.56.1`). Start the VM first, so that network is up.
4. From Kali, run one attack at a time:

| Attack | Command on Kali | What detects it |
|---|---|---|
| Port scan | `sudo nmap -sS -p 1-1000 192.168.56.1` | The model: PortScan |
| SYN flood (Ctrl+C after about 10 s) | `sudo hping3 -S -p 8080 -i u2000 192.168.56.1` | The rule: Flood (rule) |
| HTTP flood | `ab -n 5000 -c 50 http://192.168.56.1:8080/` | The rule: Flood (rule) |

Browse a few websites on Windows first to show that normal traffic gives no alerts. While you attack, also record the traffic with Wireshark on the same interface, so you can replay it if anything goes wrong on the day.

Automatic mode also watches your Wi-Fi or Ethernet network at the same time. Your laptop only sees its own traffic on Wi-Fi, so to test there, attack it from another device you own on the same network.

## What "detection time" means

Detection time is measured from the last packet of a flow (or the end of the flooding second, for the rule) to the alert. A port scan probe closes with a reset, so it is judged straight away, in a few milliseconds. Flows that never close are judged after 3 seconds of silence (`idle_timeout` in `nids/features.py`).

## Train again (optional)

Put the 8 CSV files from MachineLearningCSV.zip (https://www.unb.ca/cic/datasets/ids-2017.html) in `data`, then run `train.bat`. It replaces the files in `model`.

## Problems and fixes

| Problem | Fix |
|---|---|
| Live mode shows 0 packets | Run as Administrator, check Npcap is installed, and check that the "Watching" line lists your network |
| "No network connection. Waiting for one..." | The laptop has no network with a real address. Connect to Wi-Fi or plug in a cable; the app picks it up within 5 seconds |
| "No libpcap provider available" | Install Npcap with WinPcap compatible mode, then restart |
| Error loading the model | Run `pip install scikit-learn==1.9.1`, or train again |
| Fast scans lose packets | Scan more slowly, for example add `--max-rate 300` to nmap |
