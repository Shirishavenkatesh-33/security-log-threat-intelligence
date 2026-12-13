import pandas as pd
import re
import ipaddress
from threat_detection import parse_details

SEVERITY_COLORS = {'Critical':'#EF4444','High':'#F97316','Medium':'#EAB308','Low':'#22C55E'}
COLUMNS = ['Alert_ID','Timestamp','Event_ID','Computer','Username','Source_IP','Threat','Severity','Reason','Recommended_Action','MITRE_ATTCK_ID','Attack_Category','Affected_Process','Attack_Description']

def generate_alerts(logs, failed_login_threshold=5):
    alerts = []
    auth_events = {}
    spraying = {}
    def add(row, threat, severity, reason, action):
        mappings = {
            'Suspected Password Spraying': ('T1110.003', 'Credential Access', 'Low-volume invalid-password failures across multiple accounts; requires investigation.'),
            'Possible Password Spraying': ('T1110.003', 'Credential Access', 'Repeated invalid-password failures across multiple accounts from one source.'),
            'Possible Credential Dumping': ('T1003.001' if 'LSASS memory' in reason else 'T1003', 'Credential Access', 'Possible extraction of operating system credentials.'),
            'Possible Audit Log Tampering': ('T1070.001', 'Defense Evasion', 'Windows security audit log was cleared; authorization must be verified.'),
            'Possible Account Compromise': ('T1078', 'Defense Evasion', 'Successful authentication after repeated failures; verify whether account use was authorized.'),
            'Possible Brute Force Attack': ('T1110.001', 'Credential Access', 'Repeated authentication failures may indicate password guessing.'),
            'Possible Privilege Escalation': ('Not determined', 'Privilege Escalation', 'Suspicious execution pattern may indicate an attempt to gain privileges.'),
            'Suspicious PowerShell Execution': ('T1059.001', 'Execution', 'Suspicious PowerShell command pattern.'),
            'Possible Persistence Activity': ('T1053.005' if str(row.get('Event_ID','')).strip() == '4698' else 'T1543.003', 'Persistence', 'Service or scheduled task creation requires authorization review.'),
            'New User Account': ('T1136.001', 'Possible Persistence', 'Account creation recorded; may be legitimate.'),
        }
        technique, category, description = mappings.get(threat, ('Not determined', 'Investigation required', reason))
        if threat.startswith('Possible Print Spooler'):
            category = 'Possible Privilege Escalation'
        record = {k: row.get(k, '') for k in COLUMNS[1:6]}
        for k in ('Username',):
            if str(record[k]).strip() in ('', '-', 'None'):
                record[k] = 'Not Available'
        alerts.append(dict(Alert_ID=f'ALT-{len(alerts)+1:05d}', **record, Threat=threat, Severity=severity, Reason=reason, Recommended_Action=action, MITRE_ATTCK_ID=technique, Attack_Category=category, Affected_Process=row.get('_affected_process') or 'Not Available', Attack_Description=description))
    for _, row in logs.copy().fillna('').iterrows():
        eid = re.sub(r'\.0$', '', str(row.get('Event_ID','')).strip())
        raw = str(row.get('Event_Details',''))
        try:
            d = {str(k).lower():str(v) for k,v in (parse_details(raw) or {}).items()}
        except (ValueError, TypeError, AttributeError):
            d = {}
        def get(*keys):
            return next((d[k.lower()] for k in keys if d.get(k.lower())), '')
        image = get('Image','NewProcessName').lower()
        command = get('CommandLine','ProcessCommandLine').lower()
        target = get('TargetObject').lower()
        loaded = get('ImageLoaded').lower()
        module = get('Details').lower()
        provider = str(row.get('Provider','')).lower()
        sysmon = 'sysmon' in provider or not provider
        row['_affected_process'] = get('Image','NewProcessName','SourceImage','ProcessName')
        row['Username'] = row.get('Username','') or get('TargetUserName','SubjectUserName','User')
        row['Source_IP'] = row.get('Source_IP','') or get('IpAddress','SourceIp')
        # Collect timestamped authentication events by source IP.
        try:
            addr = ipaddress.ip_address(str(row['Source_IP']).strip())
            ip = str(getattr(addr, 'ipv4_mapped', None) or addr)
        except ValueError:
            ip = ''
        timestamp = pd.to_datetime(row.get('Timestamp', ''), errors='coerce', utc=True)
        invalid_kerberos = eid == '4771' and get('Status','FailureCode').strip().lower() in ('0x18','0x00000018','24')
        if ip and pd.notna(timestamp) and (eid in ('4624','4625') or invalid_kerberos):
            row['Source_IP'] = ip
            auth_events.setdefault(ip, []).append((timestamp, eid == '4624', row.copy()))
        if eid == '4625':
            add(row,'Failed Login Attempt','Low','Authentication failed','Review login history')
        elif eid == '4771':
            status = get('Status','FailureCode').strip().lower()
            if status in ('0x18','0x00000018','24'):
                add(row,'Kerberos Authentication Failure','Low','Kerberos invalid pre-authentication information','Review authentication history')
                user = str(row['Username']).strip().lower()
                try:
                    addr = ipaddress.ip_address(str(row['Source_IP']).strip())
                    ip = str(getattr(addr,'ipv4_mapped',None) or addr)
                except ValueError:
                    ip = ''
                if ip and user not in ('','-','not available'):
                    row['Source_IP'] = ip
                    spraying.setdefault((str(row.get('Computer','')).lower(),ip),[]).append((user,row.copy()))
        elif eid == '4740':
            add(row,'Account Lockout','Medium','Account locked out','Review authentication history')
        elif eid == '4720':
            add(row,'New User Account','Medium','Account creation recorded','Verify authorization')
        elif eid == '1102':
            add(row,'Possible Audit Log Tampering','High','Security audit log cleared','Verify authorized maintenance')
        elif eid in ('4697','7045','4698'):
            add(row,'Possible Persistence Activity','Medium','Service or scheduled task installed or created','Verify authorization and executable path')
        elif eid == '4672':
            add(row,'Privileged Logon Activity','Low','Special privileges assigned; may be normal','Review account context')
        if eid in ('1','4688') and ('pocacct.exe' in image or 'payload.dll' in command):
            add(row,'Possible Privilege Escalation','High','Suspicious process or payload pattern','Investigate process and privileges')
        if eid == '13' and sysmon and 'cve-2020-1030' in target and 'spoolsv.exe' in image:
            add(row,'Possible Print Spooler Exploitation','High','CVE-2020-1030 registry pattern','Investigate registry changes')
        if eid == '7' and sysmon and 'payload.dll' in loaded and 'spoolsv.exe' in image and get('Signed').lower() == 'false':
            add(row,'Possible Print Spooler Exploitation - Unsigned DLL','Critical','Spooler loaded unsigned payload DLL','Investigate host and DLL')
        if eid == '13' and sysmon and 'copyfiles\\payload\\module' in target and 'payload.dll' in module:
            add(row,'Possible Print Spooler Payload Registration','High','Suspicious DLL registration','Review spooler configuration')
        if eid in ('1','4688','4104'):
            script = command + ' ' + get('ScriptBlockText').lower()
            if ('powershell' in image or 'powershell' in command or eid == '4104') and any(x in script for x in ('-encodedcommand','-enc ','frombase64string','invoke-expression','downloadstring')):
                add(row,'Suspicious PowerShell Execution','High','Potentially suspicious PowerShell command pattern','Review script and parent process')
        if eid in ('1','4688') and re.search(r'(?<![a-z0-9_.-])gsecdump\.exe(?![a-z0-9_.-])', ' '.join((image, command, raw.lower()))):
            add(row,'Possible Credential Dumping','High','Credential dumping tool reference (gsecdump.exe) in process creation event; MITRE T1003','Investigate process execution and verify authorization')
        if eid == '10' and sysmon and get('TargetImage').lower().endswith('lsass.exe'):
            try: access = int(get('GrantedAccess'),16)
            except ValueError: access = 0
            if access & 0x10:
                add(row,'Possible Credential Dumping','High','Process requested LSASS memory-read access; legitimate tools may also do this','Verify source process and authorization')
        if any(x in raw.lower() for x in ('ransomware','malware detected','trojan detected','malicious payload')):
            add(row,'Possible Malware Activity','High','Malware-related keyword present; not proof of infection','Validate original event and supporting evidence')
    # Five-minute rolling window, grouped by source IP.
    from collections import deque
    for ip, events in auth_events.items():
        window = deque()
        peak = []
        for timestamp, success, row in sorted(events, key=lambda item: item[0]):
            while window and (timestamp - window[0][0]).total_seconds() > 300:
                window.popleft()
            if not success:
                window.append((timestamp, row))
                if len(window) > len(peak):
                    peak = list(window)
            else:
                user = str(row.get('Username', '')).strip().lower()
                host = str(row.get('Computer', '')).strip().lower()
                matching = [r for t, r in window if t < timestamp and user not in ('', '-', 'not available') and host not in ('', '-') and str(r.get('Username','')).strip().lower() == user and str(r.get('Computer','')).strip().lower() == host]
                if len(matching) >= failed_login_threshold:
                    add(row, 'Possible Account Compromise', 'High', f'Successful login after {len(matching)} failures for the same account, host and IP within 5 minutes; not proof of compromise', 'Verify account owner and investigate login activity')
                    window = deque((t,r) for t,r in window if not (str(r.get('Username','')).strip().lower() == user and str(r.get('Computer','')).strip().lower() == host))
        if len(peak) >= failed_login_threshold:
            severity = 'High' if len(peak) >= 2 * failed_login_threshold else 'Medium'
            add(peak[-1][1], 'Possible Brute Force Attack', severity, f'{len(peak)} failed logins from {ip} within 5 minutes', 'Review source IP and affected accounts')
    for (_, ip), attempts in spraying.items():
        timed = []
        for user, row in attempts:
            timestamp = pd.to_datetime(row.get('Timestamp',''), errors='coerce', utc=True)
            if pd.notna(timestamp):
                timed.append((timestamp,user,row))
        timed.sort(key=lambda item:item[0])
        left = 0
        counts = {}
        best = (0,0,None)
        for right,(timestamp,user,row) in enumerate(timed):
            counts[user] = counts.get(user,0)+1
            while (timestamp-timed[left][0]).total_seconds()>60:
                old = timed[left][1]
                counts[old] -= 1
                if not counts[old]: del counts[old]
                left += 1
            if len(counts)>best[0]: best = (len(counts),right-left+1,row)
        users, total, row = best
        if users >= 2:
            high = users >= 5
            add(row,'Possible Password Spraying' if high else 'Suspected Password Spraying','High' if high else 'Medium',f'{total} Kerberos invalid-password failures across {users} distinct accounts from {ip} within 60 seconds; not proof of spraying','Review source host, affected accounts and authorization')
    result = pd.DataFrame(alerts,columns=COLUMNS)
    result['Priority'] = result['Severity'].map({'Critical':4,'High':3,'Medium':2,'Low':1})
    if not result.empty:
        result['Priority'] = result['Severity'].map({'Critical':4,'High':3,'Medium':2,'Low':1})
        result = result.sort_values('Priority',ascending=False,kind='stable').reset_index(drop=True)
    return result

def severity_summary(alerts):
    return {level:int((alerts['Severity']==level).sum()) for level in SEVERITY_COLORS}
