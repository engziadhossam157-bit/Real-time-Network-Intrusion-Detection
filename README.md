# Real-Time Network Intrusion Detection (web app)

This app watches network traffic, groups packets into flows, and uses a machine learning model trained on CICIDS2017 to label each flow as normal traffic or an attack type (DoS, DDoS, PortScan, BruteForce, WebAttack, Bot). Attacks show up live on a dashboard in your browser, with the time it took to detect them.

It has three modes:

| Mode | What it does | When to use it |
|---|---|---|
| Live capture | Captures real packets from a network card | The real demo, with attacks from your Kali VM |
| Replay a .pcap file | Plays a saved capture as if it were live | Testing at home, or a backup if live capture fails during the presentation |
| Demo | Replays labelled CICIDS2017 test flows and shows if each answer was right | Showing the model when there is no lab network |

## Folder layout

```
nids-app/
  app.py              the web app (Flask)
  train.py            trains the model on CICIDS2017
  nids/features.py    turns packets into flows and flows into features
  nids/engine.py      capture, classification and statistics
  templates/index.html  the dashboard
  data/               put the CICIDS2017 CSV files here
  model/              train.py saves the model here
```

## Setup on Windows (once)

1. Install Python 3.11 or 3.12 from python.org. Tick "Add Python to PATH" in the installer.
2. Install Npcap from https://npcap.com. In the installer, tick "Install Npcap in WinPcap API-compatible Mode". Scapy needs it to capture packets on Windows.
3. Open Command Prompt in the `nids-app` folder and run:
   ```
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   ```

## Train the model (once)

1. Download CICIDS2017 from https://www.unb.ca/cic/datasets/ids-2017.html (fill in the form, then download `MachineLearningCSV.zip`).
2. Unzip it and copy the 8 CSV files into the `data` folder.
3. Run `train.bat` (or `python train.py`).

Training takes about 5 to 20 minutes on a laptop. The script:

- groups the 15 labels into attack families and drops Infiltration and Heartbleed (too few rows),
- removes duplicate rows and keeps 400,000 benign rows so it fits in memory,
- splits the data 70% train, 15% validation, 15% test, before any balancing,
- trains Random Forest and XGBoost, picks the one with the best macro-F1 on the validation set, and tests it once on the test set.

It saves `model.joblib`, `meta.json`, `report.txt` (per-class precision, recall, F1 and the confusion matrix) and `demo_flows.csv` in the `model` folder. Put the numbers from `report.txt` in your final report.

## Run the app

Run `run.bat`. It asks for Administrator rights, because capturing packets on Windows needs them. Then open http://127.0.0.1:5000 in your browser.

Pick a mode, press Start, and watch the dashboard. The alert threshold slider sets how sure the model must be before it raises an alert (default 60%).

## The lab demo (live mode)

Only attack machines you own, inside your own virtual network.

1. In VirtualBox, give your Kali VM a "Host-only Adapter" network. Your Windows PC is then usually `192.168.56.1` and Kali is `192.168.56.10x`.
2. On Windows, start a small web server as a target: `python -m http.server 8080`
3. In the app choose Live capture, pick the interface called "VirtualBox Host-Only Ethernet Adapter", and press Start.
4. From Kali, run one attack at a time and watch the dashboard:

| Attack | Command on Kali | Expected label |
|---|---|---|
| Port scan | `sudo nmap -sS -p 1-2000 192.168.56.1` | PortScan |
| SYN flood (stop it after about 10 s with Ctrl+C) | `sudo hping3 -S -p 8080 --flood 192.168.56.1` | DoS or DDoS |
| Slow HTTP DoS | `slowhttptest -c 500 -H -u http://192.168.56.1:8080 -l 30` | DoS |
| HTTP flood | `ab -n 20000 -c 200 http://192.168.56.1:8080/` | DoS |

While you run the attacks, also record them with Wireshark on the same interface and save the capture as a .pcap file. Then you can replay the same attacks in "Replay a .pcap file" mode if anything goes wrong on presentation day.

## What "detection time" means

Detection time is measured from the last packet of a flow to the alert on the dashboard. A flow that closes normally (a port scan probe ends with a reset) is classified straight away, in a few milliseconds. A flood never closes its flows, so the app waits until a flow has been quiet for 3 seconds before it judges it. That is why floods show about 3 to 4 seconds. You can change this wait with `idle_timeout` in `nids/features.py`.

## Things to write in the final report

- The model was trained on CICIDS2017 lab traffic, and your Kali attacks come from different tools and a different network. Some attacks may get a different label or be missed. Report this honestly and compare it with the dataset results. This is the gap from papers 9 and 10 in Milestone 2.
- Destination Port is left out of the features on purpose, so the model cannot learn "port 80 means attack".
- CICFlowMeter, which made CICIDS2017, ends flows after 120 seconds of silence. This app uses 3 seconds so alerts come faster, so long flows are cut into shorter pieces than in the dataset.

## Problems and fixes

| Problem | Fix |
|---|---|
| "No trained model yet" | Run train.py first |
| Live mode shows 0 packets | Run as Administrator, check Npcap is installed, and pick the right interface |
| "No libpcap provider available" | Install Npcap with WinPcap compatible mode, then restart |
| Training runs out of memory | Run `python train.py --benign-cap 150000` |
