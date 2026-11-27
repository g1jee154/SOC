"""
ui/theme.py — Dark Navy / Charcoal Enterprise SOC Styling
"""
import streamlit as st


def inject_theme_css():
    st.markdown("""
    <style>
      .stApp { background-color: #0b1120; color: #e2e8f0; }
      section[data-testid="stSidebar"] { background-color: #0f172a; border-right: 1px solid #1e293b; }
      div[data-testid="metric-container"] {
        background-color: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 14px;
      }
      .soc-badge-critical { background: #7f1d1d; color: #fca5a5; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }
      .soc-badge-high { background: #7c2d12; color: #fdba74; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }
      .soc-badge-medium { background: #713f12; color: #fde047; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }
      .soc-badge-low { background: #334155; color: #cbd5e1; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 0.75rem; }
    </style>
    """, unsafe_allow_html=True)
