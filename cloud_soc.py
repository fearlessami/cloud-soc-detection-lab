"""Cloud SOC: simulate cloud audit logs, inject 3 attacks, detect with rules + ML, build dashboard & report.
Run: python cloud_soc.py   (needs pandas, scikit-learn, matplotlib, python-docx)"""
import json, random, os
from datetime import datetime, timedelta
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
random.seed(7); np.random.seed(7)
OUT = os.path.dirname(os.path.abspath(__file__)); os.makedirs(f"{OUT}/output", exist_ok=True)
T0 = datetime(2026, 11, 2)
USERS = {u: dict(ip=f"10.0.{i}.{10+i}", role=r) for i, (u, r) in enumerate(
    [("alice","dev"),("bob","dev"),("carol","dev"),("dave","ops"),("erin","ops"),("frank","finance"),
     ("grace","finance"),("heidi","hr"),("ivan","dev"),("judy","ops"),("mallory","dev"),("svc-backup","service")])}
SENSITIVE = {"finance-reports","hr-records"}
rows = []
def ev(t, user, name, ip, country="PK", src="signin.amazonaws.com", bucket="", bytes_=0, status="Success", target="", label="normal"):
    rows.append(dict(time=t, user=user, eventName=name, sourceIP=ip, country=country, eventSource=src,
                     bucket=bucket, bytes=bytes_, status=status, target=target, label=label))
# ---- Task 1: normal activity (7 days) ----
for d in range(7):
    for u, p in USERS.items():
        if p["role"] == "service":
            for h in (1, 13):
                ev(T0+timedelta(days=d, hours=h),u,"PutObject",p["ip"],src="s3.amazonaws.com",bucket="logs-archive",bytes_=random.randint(5000000,9000000))
            continue
        if d in (5,6) and random.random()<.7: continue
        t = T0+timedelta(days=d, hours=random.randint(8,10), minutes=random.randint(0,59))
        if random.random()<.06: ev(t-timedelta(minutes=2),u,"ConsoleLogin",p["ip"],status="Failure")
        ev(t,u,"ConsoleLogin",p["ip"])
        for _ in range(random.randint(8,20)):
            t += timedelta(minutes=random.randint(5,30))
            n = random.choice(["GetObject","GetObject","PutObject","ListBucket","DescribeInstances","AssumeRole"])
            b = {"dev":"dev-artifacts","ops":"logs-archive","finance":"finance-reports","hr":"hr-records"}.get(p["role"], "app-assets")
            if random.random()<.15: b="app-assets"
            src = "ec2.amazonaws.com" if n=="DescribeInstances" else "sts.amazonaws.com" if n=="AssumeRole" else "s3.amazonaws.com"
            ev(t,u,n,p["ip"],src=src,bucket=b if src=="s3.amazonaws.com" else "",
               bytes_=random.randint(20000,3000000) if n in("GetObject","PutObject") else 0)
# ---- Task 2: attacks ----
A1, A2, A3 = "A1_suspicious_login", "A2_privilege_escalation", "A3_data_exfiltration"
ATK_IP, ATK_C = "185.220.101.45", "RO"
t = T0+timedelta(days=4, hours=2, minutes=10)            # A1: brute force then success from foreign IP (night)
for i in range(40):
    ev(t+timedelta(seconds=i*6),"frank","ConsoleLogin",ATK_IP,ATK_C,status="Failure",label=A1)
ev(t+timedelta(seconds=260),"frank","ConsoleLogin",ATK_IP,ATK_C,label=A1)
t2 = t+timedelta(minutes=8)                              # A2: privilege escalation
ev(t2,"frank","ListUsers",ATK_IP,ATK_C,src="iam.amazonaws.com",label=A2)
ev(t2+timedelta(minutes=1),"frank","AttachUserPolicy",ATK_IP,ATK_C,src="iam.amazonaws.com",target="frank<-AdministratorAccess",label=A2)
ev(t2+timedelta(minutes=2),"frank","CreateAccessKey",ATK_IP,ATK_C,src="iam.amazonaws.com",target="frank",label=A2)
ev(t2+timedelta(minutes=3),"frank","CreateUser",ATK_IP,ATK_C,src="iam.amazonaws.com",target="backdoor-admin",label=A2)
ev(t2+timedelta(minutes=4),"frank","StopLogging",ATK_IP,ATK_C,src="cloudtrail.amazonaws.com",target="trail-main",label=A2)
t3 = t2+timedelta(minutes=10)                            # A3: abnormal storage access / large transfer
for i in range(60):
    ev(t3+timedelta(seconds=i*20),"frank","GetObject",ATK_IP,ATK_C,src="s3.amazonaws.com",
       bucket=random.choice(["hr-records","finance-reports"]),bytes_=random.randint(80000000,250000000),label=A3)
df = pd.DataFrame(rows).sort_values("time").reset_index(drop=True)
df["time"] = pd.to_datetime(df["time"]); df["hour"] = df.time.dt.floor("h")
df.to_csv(f"{OUT}/output/cloud_audit_logs_labeled.csv", index=False)
with open(f"{OUT}/output/cloud_audit_logs.json","w") as f:   # CloudTrail-style, no labels, for SIEM ingestion
    for r in df.drop(columns=["label","hour"]).itertuples():
        f.write(json.dumps(dict(eventTime=r.time.isoformat()+"Z",userIdentity=r.user,eventName=r.eventName,
            sourceIPAddress=r.sourceIP,country=r.country,eventSource=r.eventSource,bucket=r.bucket,bytes=r.bytes,
            status=r.status,target=r.target))+"\n")
# ---- Task 3: detection ----
df["flag_rule"] = ""
fl = df[(df.eventName=="ConsoleLogin")&(df.status=="Failure")]
for (u,ip),g in fl.groupby(["user","sourceIP"]):
    s = pd.Series(1,index=g.time.values).sort_index()
    c = s.rolling("5min").sum()
    hot = set(c.index[c>=10])
    df.loc[g.index[g.time.isin(hot)],"flag_rule"]="R1 brute-force (>=10 fails/5min)"
home = {u:p["ip"] for u,p in USERS.items()}
m = (df.eventName=="ConsoleLogin")&(df.status=="Success")&((df.country!="PK")|(df.sourceIP!=df.user.map(home)))
df.loc[m,"flag_rule"]="R2 login from new IP/country"
df.loc[df.eventName.isin(["AttachUserPolicy","CreateAccessKey","CreateUser","StopLogging","ListUsers"]),"flag_rule"]="R3 IAM privilege change / audit tampering"
df.loc[(df.eventName=="GetObject")&(df.bytes>5e7),"flag_rule"]="R4 large S3 download (>50MB)"
df.loc[(df.country!="PK")&(df.flag_rule==""),"flag_rule"]="R5 activity from foreign IP"
feat = df.groupby(["user","hour"]).agg(events=("eventName","size"),
    fails=("status",lambda s:(s=="Failure").sum()), mb=("bytes",lambda s:s.sum()/1e6),
    iam=("eventSource",lambda s:(s=="iam.amazonaws.com").sum()), foreign=("country",lambda s:(s!="PK").sum()),
    sens=("bucket",lambda s:s.isin(SENSITIVE).sum())).reset_index()
feat["night"] = (feat.hour.dt.hour<6).astype(int)
X = feat[["events","fails","mb","iam","foreign","night","sens"]]
iso = IsolationForest(n_estimators=300, contamination=0.01, random_state=1).fit(X)
feat["score"] = -iso.score_samples(X); feat["ml_anomaly"] = iso.predict(X)==-1
df = df.merge(feat[["user","hour","score","ml_anomaly"]], on=["user","hour"], how="left")
df["detected"] = (df.flag_rule!="")|df.ml_anomaly
df["is_attack"] = df.label!="normal"
def metrics(mask, name):
    tp=(mask&df.is_attack).sum(); fp=(mask&~df.is_attack).sum(); fn=(~mask&df.is_attack).sum()
    return dict(detector=name,TP=int(tp),FP=int(fp),FN=int(fn),precision=round(tp/max(tp+fp,1),3),recall=round(tp/max(tp+fn,1),3))
res = pd.DataFrame([metrics(df.flag_rule!="","Rules"),metrics(df.ml_anomaly,"IsolationForest"),metrics(df.detected,"Rules+ML")])
per = df[df.is_attack].groupby("label").agg(events=("label","size"),rules=("flag_rule",lambda s:(s!="").sum()),ml=("ml_anomaly","sum"),detected=("detected","sum"))
res.to_csv(f"{OUT}/output/detection_metrics.csv",index=False); per.to_csv(f"{OUT}/output/per_attack_detection.csv")
print(res.to_string(index=False)); print(per)
# ---- charts ----
plt.rcParams.update({"figure.dpi":110,"axes.spines.top":False,"axes.spines.right":False})
def save(n): plt.tight_layout(); plt.savefig(f"{OUT}/output/{n}.png"); plt.close()
h=df.groupby("hour").size(); a=df[df.is_attack].groupby("hour").size().reindex(h.index,fill_value=0)
plt.figure(figsize=(9,3.2)); plt.plot(h.index,h.values,color="#2b6cb0",label="All events"); plt.plot(a.index,a.values,color="#e53e3e",label="Attack events")
plt.title("Events per hour"); plt.legend(); save("fig1_events_per_hour")
f=df[df.eventName=="ConsoleLogin"].copy(); f["h"]=f.time.dt.floor("h")
p=f.pivot_table(index="h",columns="status",values="user",aggfunc="count",fill_value=0)
plt.figure(figsize=(9,3.2)); p.plot(kind="area",ax=plt.gca(),color=["#e53e3e","#38a169"]); plt.title("Console logins: Success vs Failure (A1 spike)"); save("fig2_logins")
x=df.groupby("user").bytes.sum().div(1e9).sort_values()
plt.figure(figsize=(7,3.5)); x.plot(kind="barh",color=["#e53e3e" if u=="frank" else "#718096" for u in x.index]); plt.title("Data volume per user (GB) - A3"); save("fig3_bytes")
plt.figure(figsize=(7,3.5)); plt.scatter(feat.events,feat.mb,c=feat.ml_anomaly.map({True:"#e53e3e",False:"#a0aec0"}),s=18)
plt.xlabel("events / user-hour"); plt.ylabel("MB transferred"); plt.title("IsolationForest: anomalous user-hours (red)"); save("fig4_ml")
res.set_index("detector")[["precision","recall"]].plot(kind="bar",figsize=(6,3.2),color=["#2b6cb0","#38a169"],rot=0); plt.title("Detection quality"); plt.ylim(0,1.05); save("fig5_metrics")
# ---- dashboard ----
alerts = df[df.flag_rule!=""].groupby("flag_rule").size().sort_values(ascending=False)
tbl = df.loc[df.detected, ["time","user","eventName","sourceIP","country","flag_rule","ml_anomaly"]].to_html(index=False,border=0)
imgs = "".join(f'<img src="{n}.png">' for n in ["fig1_events_per_hour","fig2_logins","fig3_bytes","fig4_ml","fig5_metrics"])
html=f"""<!doctype html><meta charset=utf-8><title>Cloud SOC Dashboard</title><style>body{{font:14px system-ui;background:#f7fafc;margin:20px;color:#1a202c}}
.k{{display:inline-block;background:#fff;padding:12px 20px;margin:4px;border-radius:8px;box-shadow:0 1px 3px #0002}}.k b{{font-size:24px;display:block}}
img{{width:48%;min-width:340px;margin:6px;background:#fff;border-radius:8px}}table{{background:#fff;border-collapse:collapse;font-size:12px}}td,th{{padding:4px 8px;border-bottom:1px solid #e2e8f0}}</style>
<h1>Cloud SOC Dashboard</h1><div><div class=k><b>{len(df)}</b>events</div><div class=k><b>{int((df.flag_rule!='').sum())}</b>rule alerts</div>
<div class=k><b>{int(df.ml_anomaly.sum())}</b>ML-flagged events</div><div class=k><b>{res.recall.iloc[2]:.0%}</b>recall (rules+ML)</div><div class=k><b>{res.precision.iloc[2]:.0%}</b>precision</div></div>
<h3>Alerts by rule</h3>{alerts.to_frame('count').to_html(border=0)}<h3>Charts</h3>{imgs}<h3>Alert feed</h3>{tbl}"""
open(f"{OUT}/output/dashboard.html","w",encoding="utf-8").write(html)
# ---- report ----
from docx import Document
from docx.shared import Inches
d=Document(); d.add_heading("Cloud SOC: Simulation, Attack Generation and Detection",0)
def H(t): d.add_heading(t,1)
def P(t): d.add_paragraph(t)
def B(items): [d.add_paragraph(i,style="List Bullet") for i in items]
def IMG(n,c): d.add_picture(f"{OUT}/output/{n}.png",width=Inches(5.8)); P(c)
def TBL(frame):
    t=d.add_table(rows=1,cols=len(frame.columns)); t.style="Light Grid Accent 1"
    for i,c in enumerate(frame.columns): t.rows[0].cells[i].text=str(c)
    for r in frame.itertuples(index=False):
        cs=t.add_row().cells
        for i,v in enumerate(r): cs[i].text=str(v)
H("1. Introduction"); P("This project implements a defensive Cloud Security Operations Center (SOC) on a fully simulated cloud environment. Synthetic cloud audit logs (modelled on AWS CloudTrail) cover identity, storage and compute services. Three controlled attacks are injected, then detected with SIEM-style rules and a machine-learning anomaly detector. No real cloud accounts, networks or personal data are used.")
H("2. System Architecture and Simulation (Task 1)")
P("Components: 12 simulated identities (developers, ops, finance, HR, one service account), five S3-style buckets (two sensitive: finance-reports, hr-records), IAM/STS identity services, an EC2 workload API, and CloudTrail-like audit logging forwarded to a SIEM.")
P("Data flow: Cloud services -> audit log (JSON lines) -> SIEM ingestion (Splunk/Wazuh) -> detection rules + IsolationForest -> alerts -> dashboard.")
P("Protocol stack: management console and API calls use HTTPS (HTTP over TLS 1.2/1.3 over TCP/IP). Log shipping to the SIEM uses the Splunk HTTP Event Collector (TCP 8088) or the Wazuh agent (TCP 1514, encrypted). Each audit event corresponds to one authenticated REST API call (e.g. ConsoleLogin, GetObject, AttachUserPolicy); sourceIPAddress is the TCP source of that HTTPS request.")
P(f"Normal behaviour: 7 days of office-hours activity (login 08:00-10:59, 8-20 actions per user per day, access mostly to the user's own department bucket, quiet weekends, nightly service-account backups). Total events including attacks: {len(df)}.")
H("3. Attack Scenarios (Task 2)")
TBL(pd.DataFrame([
 ["A1 Suspicious login","Credential stuffing on user 'frank' from 185.220.101.45 (RO) at 02:10 on day 5: 40 failed logins in ~4 min, then a success.","Failure burst, new country/IP, off-hours success","ConsoleLogin"],
 ["A2 Privilege escalation","With the stolen session the attacker lists users, attaches AdministratorAccess, creates an access key and a backdoor user, then stops CloudTrail.","IAM changes by a finance user, audit tampering","ListUsers, AttachUserPolicy, CreateAccessKey, CreateUser, StopLogging"],
 ["A3 Abnormal storage access / exfiltration","60 GetObject calls on hr-records and finance-reports, 80-250 MB each (~10 GB total) in 20 minutes from the foreign IP.","Huge byte volume, sensitive buckets, outside normal pattern","GetObject"]],
 columns=["Scenario","Procedure","Expected indicators","Events"]))
P("Ground truth: every attack event carries a label (A1/A2/A3) in cloud_audit_logs_labeled.csv; the unlabeled cloud_audit_logs.json is what the SIEM ingests. Normal activity is shown for comparison in the figures below.")
IMG("fig1_events_per_hour","Figure 1: Event volume per hour; the red line marks attack events.")
IMG("fig2_logins","Figure 2: Successful vs failed console logins; the failure spike is A1.")
IMG("fig3_bytes","Figure 3: Data volume per user; 'frank' is an outlier because of A3.")
H("4. Detection (Task 3)")
P("Network capture: this report relies on cloud audit logs, the primary evidence in a cloud SOC. Packet capture (Wireshark) of the HTTPS/log-shipping traffic can be added with filters such as 'tcp.port==8088 || tcp.port==1514'.")
H("4.1 Wireshark Evidence (insert your screenshots here)")
for n,t,fl in [("1","Brute-force burst: many HTTPS connections to the login endpoint from one external IP (A1)","ip.src==185.220.101.45 && tcp.flags.syn==1 ; then Statistics > Conversations"),
 ("2","TLS handshake (Client Hello, SNI, Server Hello) of a console/API session","tls.handshake.type==1"),
 ("3","Log shipping to SIEM: Splunk HEC on port 8088 or Wazuh agent on port 1514","tcp.port==8088 || tcp.port==1514"),
 ("4","Large outbound transfer to the attacker IP (A3): Statistics > IO Graph and Conversations sorted by bytes","ip.dst==185.220.101.45 && tcp.len>1000"),
 ("5","DNS lookups for the cloud endpoints (s3 / iam / signin) for normal vs attack traffic","dns.qry.name contains \"amazonaws\"")]:
    P(f"[INSERT SCREENSHOT {n} HERE] Figure W{n}: {t}. Display filter: {fl}")
    P("Observation: (write 2-3 lines about what the screenshot shows and how it matches the log evidence)")
P("Detection rules (also provided as Splunk SPL in splunk_queries.spl and Wazuh XML in wazuh_rules.xml):")
B(["R1 >=10 failed logins by one user from one IP within 5 min","R2 successful login from a new IP / country","R3 IAM privilege change, access-key creation or CloudTrail StopLogging","R4 single S3 download larger than 50 MB","R5 any activity from a foreign IP"])
P("ML: an IsolationForest (300 trees, contamination 1%) is trained on per user-hour features: event count, failures, MB transferred, IAM calls, foreign-IP events, night flag, sensitive-bucket accesses.")
IMG("fig4_ml","Figure 4: Anomalous user-hours flagged by the model.")
P("Results (event level, against ground truth):"); TBL(res)
P("Per attack:"); TBL(per.reset_index())
IMG("fig5_metrics","Figure 5: Precision and recall of each detector.")
P("The dashboard (output/dashboard.html) summarises KPI tiles, alerts by rule, charts and the alert feed.")
H("5. Mitigation Recommendations")
B(["Enforce MFA on all console users and conditional access by country/IP.","Account lockout and rate limiting on sign-in.","Least privilege: restrict iam:AttachUserPolicy / CreateAccessKey to a break-glass role; use permission boundaries.","Protect CloudTrail with an organization trail, log file validation and alerts on StopLogging.","Data protection: Block Public Access, bucket policies limited to VPC endpoints, object-level logging and egress/volume alarms.","Automated response: disable the user and revoke sessions when R1 and R2 fire together."])
H("6. Conclusion"); P("The simulated Cloud SOC detects all three attack stages. Rules give high-precision detection of known patterns while ML covers volume-based anomalies and reduces dependence on fixed thresholds. Limitations: synthetic data, single attacker, simple thresholds. Future work: real AWS/Azure logs, per-user UEBA baselines and SOAR playbooks.")
H("Appendix: Files"); B(["cloud_soc.py - simulator, attack injector, detection, figures, report","output/ - logs, metrics, charts, dashboard.html","splunk_queries.spl, wazuh_rules.xml - SIEM content"])
d.save(f"{OUT}/output/Cloud_SOC_Automated_Results.docx")
