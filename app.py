'''
Author: Nnenna Ajayi
Student id: 21072334
Programme: MSC CYBERSCURITY
'''

import streamlit as st
import pandas as pd
import re
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime

# CONFIGURATION
st.set_page_config(page_title="SME Log Analyzer", layout="wide")
sns.set_style("whitegrid")

# PARSING FUNCTIONS

def parse_squid_log(content):
    """
    Parses Squid Proxy logs.
    Format: Timestamp Duration IP Status/Code Bytes Method URL User Hierarchy Type
    """
    data = []
    pattern = re.compile(r'^(?P<timestamp>\d+\.\d+)\s+(?P<duration>\d+)\s+(?P<ip>[\d\.]+)\s+(?P<cache_result>\w+)/(?P<status_code>\d{3})\s+(?P<bytes>\d+)\s+(?P<method>\w+)\s+(?P<url>\S+)\s+(?P<user>\S+)\s+(?P<hierarchy>\S+)\s+(?P<type>\S+)')
    
    for line in content.split('\n'):
        if not line.strip(): continue
        match = pattern.search(line)
        if match:
            row = match.groupdict()
            try:
                row['datetime'] = datetime.fromtimestamp(float(row['timestamp']))
                data.append(row)
            except ValueError:
                continue
    
    df = pd.DataFrame(data)
    if not df.empty:
        df['bytes'] = df['bytes'].astype(int)
        df['duration'] = df['duration'].astype(int)
    return df

def parse_syslog_auth(content):
    """
    Parses Linux Auth logs (Syslog format).
    Format: Month Day Time Host Process[PID]: Message
    """
    data = []
    pattern = re.compile(r'^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+(?P<host>\S+)\s+(?P<process>[\w\[\]\d]+):\s+(?P<message>.*)')
    
    for line in content.split('\n'):
        if not line.strip(): continue
        match = pattern.search(line)
        if match:
            row = match.groupdict()
            try:
                # Assuming current year as syslog often lacks year
                current_year = datetime.now().year
                date_str = f"{current_year} {row['month']} {row['day']} {row['time']}"
                row['datetime'] = pd.to_datetime(date_str, format='%Y %b %d %H:%M:%S', errors='coerce')
                data.append(row)
            except ValueError:
                continue
            
    return pd.DataFrame(data)

def parse_apache_log(content):
    """
    Parses Apache/Nginx Combined logs.
    Format: IP - - [Date] "Request" Status Bytes "Referer" "UserAgent"
    """
    data = []
    pattern = re.compile(r'^(?P<ip>[\d\.]+)\s+\S+\s+\S+\s+\[(?P<timestamp>.*?)\]\s+"(?P<method>\w+)\s+(?P<url>.*?)\s+.*?"\s+(?P<status_code>\d{3})\s+(?P<bytes>\d+|-) "(?P<referer>.*?)"\s+"(?P<user_agent>.*?)"')
    
    for line in content.split('\n'):
        if not line.strip(): continue
        match = pattern.search(line)
        if match:
            row = match.groupdict()
            try:
                row['datetime'] = pd.to_datetime(row['timestamp'], format='%d/%b/%Y:%H:%M:%S %z', errors='coerce')
                data.append(row)
            except ValueError:
                continue
            
    return pd.DataFrame(data)

# RULE ENGINE

def apply_rules(df, log_type):
    suspicious = pd.DataFrame()

    # SQUID PROXY RULES
    if log_type == "Squid Proxy":
        # Rule: Tunneling (CONNECT method)
        tunneling = df[df['method'] == 'CONNECT']
        if not tunneling.empty:
            tunneling = tunneling.copy()
            tunneling['Rule'] = "Potential Tunneling (CONNECT)"
            suspicious = pd.concat([suspicious, tunneling])

        # Rule: Risky File Extensions (derived from analysis of RapidShare/Rar files)
        risky_pattern = r'\.rar$|\.exe$|\.zip$|\.bin$|\.iso$'
        risky_files = df[df['url'].str.contains(risky_pattern, case=False, regex=True)]
        if not risky_files.empty:
            risky_files = risky_files.copy()
            risky_files['Rule'] = "Risky File Download (.exe/.rar)"
            suspicious = pd.concat([suspicious, risky_files])

        # Rule: Large Data Transfer (>15MB)
        large_downloads = df[df['bytes'] > 15000000] 
        if not large_downloads.empty:
            large_downloads = large_downloads.copy()
            large_downloads['Rule'] = "Large Data Transfer (>15MB)"
            suspicious = pd.concat([suspicious, large_downloads])

    # SYSTEM AUTH RULES
    elif log_type == "Linux Auth (Syslog)":
        # Rule: Pre-Auth Scanning (Botnet Reconnaissance)
        # Detected in analysis: 66k+ preauth disconnects
        preauth_scan = df[df['message'].str.contains("preauth", case=False, na=False)]
        if not preauth_scan.empty:
            # We sample the top 100 to avoid crashing the UI with 66k rows
            preauth_scan = preauth_scan.head(100).copy()
            preauth_scan['Rule'] = "SSH Pre-Auth Scanning (Botnet)"
            suspicious = pd.concat([suspicious, preauth_scan])

        # Rule: Brute Force (Failed Password)
        failed_logins = df[df['message'].str.contains("Failed password", case=False, na=False)]
        if not failed_logins.empty:
            failed_logins['extracted_ip'] = failed_logins['message'].str.extract(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')[0]
            ip_counts = failed_logins['extracted_ip'].value_counts()
            
            threshold = st.session_state.get('bf_threshold', 3)
            attackers = ip_counts[ip_counts > threshold].index.tolist()
            
            if attackers:
                detected = failed_logins[failed_logins['extracted_ip'].isin(attackers)].copy()
                detected['Rule'] = "Brute Force Attack"
                suspicious = pd.concat([suspicious, detected])

        # Rule: Root Session Activity
        root_activity = df[(df['message'].str.contains("user root", na=False)) & (df['process'].str.contains("sshd", na=False))]
        if not root_activity.empty:
            root_activity = root_activity.copy()
            root_activity['Rule'] = "Root SSH Activity"
            suspicious = pd.concat([suspicious, root_activity])

    # APACHE WEB RULES
    elif log_type == "Apache/Nginx Web":
        # Rule: SQL Injection (Including BENCHMARK and WAITFOR based on analysis)
        sqli_pattern = r"['\"=] or ['\"=]|union select|benchmark|waitfor delay|%27"
        sqli = df[df['url'].str.contains(sqli_pattern, regex=True, case=False)]
        if not sqli.empty:
            sqli = sqli.copy()
            sqli['Rule'] = "SQL Injection Attempt"
            suspicious = pd.concat([suspicious, sqli])

        # Rule: Directory Traversal
        traversal = df[df['url'].str.contains(r'\.\./', regex=True)]
        if not traversal.empty:
            traversal = traversal.copy()
            traversal['Rule'] = "Directory Traversal"
            suspicious = pd.concat([suspicious, traversal])
            
        # Rule: Automated Scanners (User Agents)
        scanners = df[df['user_agent'].str.contains(r'nmap|sqlmap|nikto|curl|python|feedly', case=False, regex=True)]
        if not scanners.empty:
            scanners = scanners.copy()
            scanners['Rule'] = "Automated Scanner/Bot"
            suspicious = pd.concat([suspicious, scanners])

    return suspicious

# UI LAYOUT

st.title("SME Automated Log Analyzer")
st.markdown("### Dissertation Project Artifact")
st.markdown("Rule-based detection system for System, Proxy, and Web logs.")

# Sidebar
st.sidebar.header("Configuration")
log_option = st.sidebar.selectbox(
    "Select Log Format",
    ("Squid Proxy", "Linux Auth (Syslog)", "Apache/Nginx Web")
)

if log_option == "Linux Auth (Syslog)":
    st.sidebar.slider("Brute Force Threshold", 2, 20, 3, key='bf_threshold')

uploaded_file = st.sidebar.file_uploader("Upload Log File", type=['log', 'txt'])

# Main Analysis Logic
if uploaded_file is not None:
    content = uploaded_file.read().decode("utf-8", errors='ignore')
    
    # Parsing Phase
    st.info(f"Parsing file as {log_option}...")
    
    if log_option == "Squid Proxy":
        df = parse_squid_log(content)
    elif log_option == "Linux Auth (Syslog)":
        df = parse_syslog_auth(content)
    elif log_option == "Apache/Nginx Web":
        df = parse_apache_log(content)
        
    if df.empty:
        st.error("Could not parse logs. Please check if the file format matches the selected log type.")
    else:
        # General Statistics
        st.success(f"Successfully parsed {len(df)} lines.")
        
        col1, col2, col3 = st.columns(3)
        col1.metric("Total Events", len(df))
        
        if 'ip' in df.columns:
            col2.metric("Unique IPs", df['ip'].nunique())
        elif 'host' in df.columns:
            col2.metric("Unique Hosts", df['host'].nunique())
            
        if 'datetime' in df.columns and not df['datetime'].isna().all():
            col3.metric("Time Range", f"{df['datetime'].dt.hour.min()}:00 - {df['datetime'].dt.hour.max()}:00")

        with st.expander("View Raw Log Data"):
            st.dataframe(df.head(100))

        # Security Analysis (Rule Engine)
        st.divider()
        st.subheader("Threat Detection Results")
        
        suspicious_df = apply_rules(df, log_option)
        
        if not suspicious_df.empty:
            st.error(f"Alert: Detected {len(suspicious_df)} suspicious events.")
            
            # Show breakdown by Rule
            rule_counts = suspicious_df['Rule'].value_counts()
            st.bar_chart(rule_counts)
            
            st.write("Detailed Alert Log:")
            st.dataframe(suspicious_df)
        else:
            st.success("No suspicious activity detected based on current rules.")

        st.divider()
        st.subheader("Data Visualization")
        
        col_viz1, col_viz2 = st.columns(2)
        
        with col_viz1:
            st.markdown("**Traffic Volume Over Time**")
            if 'datetime' in df.columns and not df['datetime'].isna().all():
                events_over_time = df.set_index('datetime').resample('H').size()
                st.line_chart(events_over_time)
            else:
                st.write("Time data not available for visualization.")

        with col_viz2:
            if 'status_code' in df.columns:
                st.markdown("**Status Code Distribution**")
                try:
                    # Convert to numeric for plotting if needed, or keep as categorical
                    status_counts = df['status_code'].value_counts()
                    fig, ax = plt.subplots()
                    status_counts.plot(kind='pie', autopct='%1.1f%%', ax=ax)
                    ax.set_ylabel('')
                    st.pyplot(fig)
                except Exception as e:
                    st.write("Could not plot status codes.")
                    
            elif 'process' in df.columns:
                st.markdown("**Top Processes**")
                st.bar_chart(df['process'].value_counts().head(5))
            
            elif 'bytes' in df.columns:
                st.markdown("**Top High-Bandwidth URLs (Top 10)**")
                # Aggregating to avoid performance issues
                url_traffic = df.groupby('url')['bytes'].sum().sort_values(ascending=False).head(10)
                st.bar_chart(url_traffic)

else:
    st.info("Please upload a log file using the sidebar to begin analysis.")