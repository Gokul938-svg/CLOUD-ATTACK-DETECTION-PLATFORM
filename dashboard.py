import json
import pandas as pd
import streamlit as st

from database import get_all_events, get_alerts

st.set_page_config(page_title="Cloud Attack Detection Platform", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp {background:#0B1120;color:#E5E7EB}
[data-testid="stSidebar"] {background:#111C30}
.block-container {padding-top:1.5rem}
h1,h2,h3 {color:#F8FAFC}
div[data-testid="stDataFrame"] {border:1px solid #334155;border-radius:10px}
</style>
""", unsafe_allow_html=True)

@st.cache_data(ttl=15)
def load_data():
    return pd.DataFrame(get_all_events()), pd.DataFrame(get_alerts())

if st.sidebar.button("Refresh Dashboard"):
    st.cache_data.clear()
    st.rerun()

events_df, alerts_df = load_data()
st.sidebar.title("CLOUD SECURITY")
st.sidebar.caption("AWS CloudTrail Monitoring & Detection")
page = st.sidebar.radio("NAVIGATION", [
    "Overview", "All CloudTrail Events", "Security Alerts",
    "Behaviour Analysis", "Severity Analysis", "Event Investigation"
])
st.sidebar.caption("Region filter defaults to All Regions")
st.title("Cloud Attack Detection Platform")
st.caption("Centralized multi-region CloudTrail monitoring | Rule-based detection")

if not events_df.empty:
    for col in ("event_time",):
        events_df[col] = pd.to_datetime(events_df[col], utc=True, errors="coerce")
    events_df = events_df.dropna(subset=["event_time"])
    regions = ["All Regions"] + sorted(events_df["aws_region"].dropna().unique().tolist())
    selected_region = st.sidebar.selectbox("AWS Region", regions, index=0)
    if selected_region != "All Regions":
        view_events = events_df[events_df["aws_region"] == selected_region].copy()
    else:
        view_events = events_df.copy()
else:
    view_events = events_df
    selected_region = "All Regions"

if not alerts_df.empty:
    alerts_df["timestamp"] = pd.to_datetime(alerts_df["timestamp"], utc=True, errors="coerce")
    if selected_region != "All Regions":
        alerts_view = alerts_df[alerts_df["aws_region"] == selected_region].copy()
    else:
        alerts_view = alerts_df.copy()
else:
    alerts_view = alerts_df

if page == "Overview":
    st.subheader("Security Overview")
    if view_events.empty:
        st.info("No CloudTrail events are stored yet. Run python main.py to collect logs.")
    else:
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Total Events", f"{len(view_events):,}")
        c2.metric("Identities", f"{view_events['username'].nunique():,}")
        c3.metric("Regions", f"{view_events['aws_region'].nunique():,}")
        c4.metric("Security Alerts", f"{len(alerts_view):,}")
        st.subheader("Events by AWS Region")
        st.bar_chart(view_events.groupby("aws_region").size().sort_values(ascending=False))
        left,right = st.columns(2)
        with left:
            st.subheader("Events by Identity")
            st.bar_chart(view_events.groupby("username").size().sort_values(ascending=False).head(12))
        with right:
            st.subheader("Most Frequent API Activities")
            st.bar_chart(view_events.groupby("event_name").size().sort_values(ascending=False).head(12))
        st.subheader("Latest Security Alerts")
        if not alerts_view.empty:
            st.dataframe(alerts_view.sort_values("timestamp", ascending=False).head(10), use_container_width=True, hide_index=True)
        else:
            st.success("No alerts generated for the selected region.")

elif page == "All CloudTrail Events":
    st.subheader("All CloudTrail Events")
    if view_events.empty:
        st.info("No events available.")
    else:
        a,b,c = st.columns(3)
        identities = ["All Identities"] + sorted(view_events["username"].fillna("Unknown").unique().tolist())
        usersel = a.selectbox("Identity", identities)
        names = ["All Event Names"] + sorted(view_events["event_name"].dropna().unique().tolist())
        namesel = b.selectbox("Event Name", names)
        search = c.text_input("Search user / IP / action")
        filtered = view_events.copy()
        if usersel != "All Identities": filtered = filtered[filtered["username"] == usersel]
        if namesel != "All Event Names": filtered = filtered[filtered["event_name"] == namesel]
        if search:
            mask = filtered.astype(str).apply(lambda col: col.str.contains(search, case=False, regex=False)).any(axis=1)
            filtered = filtered[mask]
        st.caption(f"Showing {len(filtered):,} events | Region: {selected_region}")
        cols = [x for x in ["event_time","username","identity_type","event_name","event_source","source_ip","aws_region","error_code","login_result","mfa_used"] if x in filtered]
        st.dataframe(filtered[cols].sort_values("event_time", ascending=False), use_container_width=True, hide_index=True)

elif page == "Security Alerts":
    st.subheader("Security Alerts")
    if alerts_view.empty:
        st.info("No alerts stored yet. Run python main.py to execute the detection engine.")
    else:
        sev = st.multiselect("Severity", ["Critical","High","Medium","Low"], default=["Critical","High","Medium","Low"])
        filtered = alerts_view[alerts_view["severity"].isin(sev)].copy()
        st.dataframe(filtered.sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)

elif page == "Behaviour Analysis":
    st.subheader("Behaviour Analysis")
    if view_events.empty: st.info("No event data available.")
    else:
        st.write("Activity volume by identity")
        st.dataframe(view_events.groupby("username").agg(Total_Events=("event_id","count"), Unique_Actions=("event_name","nunique"), Unique_IPs=("source_ip","nunique"), Regions=("aws_region","nunique")).reset_index().sort_values("Total_Events",ascending=False), use_container_width=True, hide_index=True)
        st.write("Activity by region and identity")
        st.dataframe(view_events.groupby(["username","aws_region"]).size().reset_index(name="Event_Count"), use_container_width=True, hide_index=True)

elif page == "Severity Analysis":
    st.subheader("Severity Analysis")
    if alerts_view.empty: st.info("No alerts available for severity analysis.")
    else:
        counts = alerts_view.groupby("severity").size().reindex(["Critical","High","Medium","Low"], fill_value=0)
        st.bar_chart(counts)
        st.dataframe(alerts_view.groupby(["severity","detection_type"]).size().reset_index(name="Alert_Count"), use_container_width=True, hide_index=True)

elif page == "Event Investigation":
    st.subheader("Event Investigation")
    if view_events.empty: st.info("No events available.")
    else:
        choices = view_events.sort_values("event_time", ascending=False)
        labels = {f"{r.event_time} | {r.username} | {r.event_name} | {r.event_id}": r.event_id for r in choices.itertuples()}
        selected = st.selectbox("Select an event", list(labels.keys()))
        row = view_events[view_events["event_id"] == labels[selected]].iloc[0]
        st.json({k: (None if pd.isna(v) else v) for k,v in row.to_dict().items() if k != "raw_event"})
        raw = row.get("raw_event")
        if raw and isinstance(raw, str):
            try: st.json(json.loads(raw))
            except ValueError: st.code(raw)
        elif raw:
            st.json(raw)
        else:
            st.warning("Original raw JSON is not available for this older event. Newly ingested events preserve it.")

st.divider()
st.caption("Cloud Attack Detection Platform | AWS CloudTrail | Rule-Based Detection")
