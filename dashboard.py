
import streamlit as st
import pandas as pd
import textwrap

from database import get_recent_events


# -----------------------------------------
# 1. PAGE CONFIGURATION
# -----------------------------------------

st.set_page_config(
    page_title="Cloud Attack Detection Platform",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded"
)


# -----------------------------------------
# 2. CUSTOM DESIGN
# -----------------------------------------

st.markdown("""
<style>

.stApp {
    background: #0B1120;
    color: #E5E7EB;
}

[data-testid="stSidebar"] {
    background: #111C30;
    border-right: 1px solid #263650;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

h1 {
    color: #F8FAFC;
    font-weight: 750;
}

h2, h3 {
    color: #E2E8F0;
}

.metric-card {
    padding: 22px;
    border-radius: 14px;
    min-height: 125px;
    border: 1px solid #334155;
    background: linear-gradient(135deg, #172B48, #172033);
}

.metric-label {
    color: #A9BBD4;
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.metric-value {
    color: #FFFFFF;
    font-size: 32px;
    font-weight: 750;
    margin-top: 10px;
}

.metric-note {
    color: #93C5FD;
    font-size: 12px;
    margin-top: 5px;
}

.section-card {
    background: #111C30;
    padding: 18px;
    border: 1px solid #263650;
    border-radius: 14px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #263650;
    border-radius: 10px;
}

.stButton > button {
    background: #2563EB;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
}

.stButton > button:hover {
    background: #1D4ED8;
    color: white;
    border: none;
}

</style>
""", unsafe_allow_html=True)


# -----------------------------------------
# 3. LOAD DATABASE EVENTS
# -----------------------------------------

@st.cache_data(ttl=30)
def load_events():

    events = get_recent_events()

    return pd.DataFrame(events)


# Refresh button
if st.sidebar.button("Refresh Dashboard"):

    st.cache_data.clear()

    st.rerun()


df = load_events()


# -----------------------------------------
# 4. SIDEBAR NAVIGATION
# -----------------------------------------

st.sidebar.title("CLOUD SECURITY")

st.sidebar.caption("Monitoring and Analysis Platform")

st.sidebar.divider()

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Overview",
        "All Events",
        "Activity Analysis"
    ]
)

st.sidebar.divider()

st.sidebar.caption("DATA SOURCE")

st.sidebar.write("AWS CloudTrail")

st.sidebar.caption("HISTORY WINDOW")

st.sidebar.write("Last 7 days")


# -----------------------------------------
# 5. DATA PREPARATION
# -----------------------------------------

if not df.empty:

    df["event_time"] = pd.to_datetime(
        df["event_time"],
        utc=True,
        errors="coerce"
    )

    df = df.dropna(subset=["event_time"])

    df["event_date"] = (
        df["event_time"].dt.strftime("%Y-%m-%d")
    )


# -----------------------------------------
# 6. DASHBOARD HEADER
# -----------------------------------------

st.title("Cloud Attack Detection Platform")

st.caption(
    "AWS CloudTrail Security Monitoring Dashboard"
)

st.divider()


# -----------------------------------------
# 7. OVERVIEW PAGE
# -----------------------------------------

if page == "Overview":

    st.subheader("Security Overview")

    if not df.empty:

        total_events = len(df)

        total_identities = df["username"].nunique()

        failed_events = (
            df["error_code"].notna().sum()
        )

        events_without_errors = (
            total_events - failed_events
        )

        # Metric cards
        col1, col2, col3, col4 = st.columns(4)

        metrics = [
            (
                col1,
                "TOTAL EVENTS",
                total_events,
                "Last 7 days"
            ),
            (
                col2,
                "IDENTITIES",
                total_identities,
                "Unique identity names"
            ),
            (
                col3,
                "FAILED EVENTS",
                failed_events,
                "Events with error codes"
            ),
            (
                col4,
                "WITHOUT ERRORS",
                events_without_errors,
                "No error code recorded"
            )
        ]

        for column, label, value, note in metrics:

            with column:

                # FIX: Remove indentation from HTML
                card_html = textwrap.dedent(f"""
                    <div class="metric-card">
                        <div class="metric-label">{label}</div>
                        <div class="metric-value">{value:,}</div>
                        <div class="metric-note">{note}</div>
                    </div>
                """).strip()

                st.markdown(
                    card_html,
                    unsafe_allow_html=True
                )


        st.write("")

        # Event activity chart
        st.subheader("Event Activity")

        daily_events = (
            df.groupby("event_date")
            .size()
            .reset_index(name="Event Count")
        )

        daily_events = daily_events.sort_values(
            "event_date"
        )

        st.line_chart(
            daily_events.set_index("event_date"),
            y="Event Count",
            color="#38BDF8"
        )


        # Identity and event analysis
        left, right = st.columns(2)

        with left:

            st.subheader("Events by Identity")

            identity_counts = (
                df.groupby("username")
                .size()
                .sort_values(ascending=False)
            )

            st.bar_chart(
                identity_counts,
                color="#818CF8"
            )

        with right:

            st.subheader("Most Frequent Events")

            event_counts = (
                df.groupby("event_name")
                .size()
                .sort_values(ascending=False)
                .head(10)
            )

            st.bar_chart(
                event_counts,
                color="#34D399"
            )


        st.caption(
            "Failed events are not automatically security attacks. "
            "Detection rules will classify suspicious activity separately."
        )

    else:

        st.warning(
            "No events found in the last 7 days."
        )


# -----------------------------------------
# 8. ALL EVENTS PAGE
# -----------------------------------------

elif page == "All Events":

    st.subheader("All CloudTrail Events")

    if not df.empty:

        search = st.text_input(
            "Search events",
            placeholder="Search username, event name, IP..."
        )

        col1, col2 = st.columns(2)

        with col1:

            identities = [
                "All identities"
            ] + sorted(
                df["username"].dropna().unique().tolist()
            )

            selected_identity = st.selectbox(
                "Filter by identity",
                identities
            )

        with col2:

            event_types = [
                "All events"
            ] + sorted(
                df["event_name"].dropna().unique().tolist()
            )

            selected_event = st.selectbox(
                "Filter by event name",
                event_types
            )


        filtered_df = df.copy()

        if selected_identity != "All identities":

            filtered_df = filtered_df[
                filtered_df["username"] == selected_identity
            ]

        if selected_event != "All events":

            filtered_df = filtered_df[
                filtered_df["event_name"] == selected_event
            ]

        if search:

            search_columns = [
                "username",
                "event_name",
                "source_ip",
                "event_source"
            ]

            mask = pd.Series(
                False,
                index=filtered_df.index
            )

            for column in search_columns:

                mask |= (
                    filtered_df[column]
                    .fillna("")
                    .astype(str)
                    .str.contains(
                        search,
                        case=False,
                        regex=False
                    )
                )

            filtered_df = filtered_df[mask]


        st.write(
            f"Showing {len(filtered_df):,} events"
        )

        st.dataframe(
            filtered_df,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.warning("No events available.")


# -----------------------------------------
# 9. ACTIVITY ANALYSIS PAGE
# -----------------------------------------

elif page == "Activity Analysis":

    st.subheader("Identity and Activity Analysis")

    if not df.empty:

        identity_summary = (
            df.groupby("username")
            .agg(
                Total_Events=("event_id", "count"),
                Failed_Events=(
                    "error_code",
                    lambda x: x.notna().sum()
                ),
                Unique_Actions=("event_name", "nunique")
            )
            .reset_index()
            .sort_values(
                "Total_Events",
                ascending=False
            )
        )

        st.write("Identity Activity Summary")

        st.dataframe(
            identity_summary,
            use_container_width=True,
            hide_index=True
        )


        st.subheader("Event Error Analysis")

        error_events = df[
            df["error_code"].notna()
        ]

        if not error_events.empty:

            error_summary = (
                error_events.groupby("error_code")
                .size()
                .reset_index(name="Count")
                .sort_values(
                    "Count",
                    ascending=False
                )
            )

            st.bar_chart(
                error_summary.set_index("error_code"),
                color="#F87171"
            )

            st.dataframe(
                error_summary,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.info("No events with error codes found.")

    else:

        st.warning("No events available for analysis.")


# -----------------------------------------
# 10. FOOTER
# -----------------------------------------

st.divider()

st.caption(
    "Cloud Attack Detection Platform | "
    "AWS CloudTrail Monitoring | "
    "Event history: Last 7 days"
)
