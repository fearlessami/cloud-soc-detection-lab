# Cloud SOC lab on Windows

## Generate and replay audit records

From PowerShell in the project folder, use `uv` to select Python 3.11:

```powershell
uv venv --python 3.11 .venv
uv pip install --python .\.venv\Scripts\python.exe -r requirements.txt
.\.venv\Scripts\python.exe cloud_soc.py
.\.venv\Scripts\python.exe replay_lab.py
```

`output/dashboard.html` shows detection results. The generated results document is `output/Cloud_SOC_Automated_Results.docx`. The submission report is in the project root.

If Windows Application Control blocks a Python package DLL, regenerate the Python results from the Linux simulator image using Docker Desktop. The checked-in results and the verified Splunk demo are available even when the local Python dependency installation fails.

```powershell
docker compose up --build simulator
docker compose cp simulator:/app/output/. ./output
```

The replay sends synthetic records to a temporary HTTPS collector at `127.0.0.1:8443`, verifies the received records against the input and writes `evidence/received_audit_logs.json`. The manifest records the client port, receive time, event name and synthetic event timestamp. Audit addresses and timestamps describe the scenario. Loopback addresses and capture timestamps describe the replay.

## Wireshark

Install Wireshark with Npcap. Start capture on the loopback adapter using capture filter `tcp port 8443`. Run the replay, stop the capture and save it as `evidence/cloudsoc-replay.pcapng`.

- Use `tcp.port == 8443 && tls.handshake.type == 1` to find Client Hello records.
- Correlate a conversation's client port to `transport_source_port` in the replay manifest. Compare the capture timestamp to `received_utc`, since Windows can reuse client ports. Use the original `eventTime` to find the corresponding synthetic event in Splunk. The checked-in capture and the matching `evidence/packet-correlation.csv` describe one recorded run.
- Use Statistics → Conversations to show connection counts and captured bytes. The transferred payload is audit JSON. The A3 `bytes` field represents simulated object sizes.

## Splunk

1. Start Docker Desktop in Linux container mode. On Windows, use the WSL 2 backend with **Virtual Machine Platform** enabled or the Hyper-V backend with **Docker Desktop Service** running. In PowerShell set a strong lab password in `$env:SPLUNK_PASSWORD`, then run `docker compose --profile siem up -d --build splunk`. The Compose service accepts the Splunk image license terms. The build includes the Cloud SOC app and the received audit file so the container can start without Windows drive sharing.
2. Open [Splunk Web](http://localhost:8000), sign in as `admin` and open **Cloud SOC** under Apps. The app indexes the collector's received JSON file and parses the original timestamps as UTC. Use the **All time** search picker.
3. Verify that `index=cloudsoc | stats count` returns 1,044 events on a fresh index. Expect one A1 failure bucket of 40 events and one unexpected success, five A2 events and 60 A3 downloads across two buckets.
4. Export the searches and capture the populated dashboard for the report. Use `splunk_queries.spl` if you are running the searches in a different Splunk installation.

On the local Windows lab, `verify_splunk.ps1` runs and checks the scenario searches against the sample's ground truth and writes their results to `evidence/splunk-search-results.json`.

On a university Splunk instance, ingest `evidence/received_audit_logs.json` as newline-delimited JSON in index `cloudsoc` with `eventTime` as the UTC timestamp.
