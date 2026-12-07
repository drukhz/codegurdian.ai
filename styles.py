"""
styles.py - Custom CSS for the dark, futuristic CodeGuardian theme (injected once by app.py).
"""

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root {
  --cg-bg: #0b1020; --cg-card: #121a33; --cg-card2: #161f3d;
  --cg-border: rgba(139, 92, 246, 0.28); --cg-purple: #8b5cf6; --cg-blue: #3b82f6;
  --cg-cyan: #22d3ee; --cg-text: #e2e8f0; --cg-muted: #94a3b8;
}
html, body, [data-testid="stAppViewContainer"] { font-family: 'Inter', sans-serif; }
[data-testid="stAppViewContainer"] {
  background:
    radial-gradient(1100px 550px at 5% -10%, rgba(139, 92, 246, 0.20), transparent 60%),
    radial-gradient(900px 500px at 100% 0%, rgba(59, 130, 246, 0.16), transparent 60%),
    var(--cg-bg);
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: #0d1430; border-right: 1px solid var(--cg-border); }
.block-container { padding-top: 2rem; max-width: 1350px; }

/* ---------- Hero ---------- */
.cg-hero { text-align: center; padding: 1.6rem 1rem 1.2rem; margin-bottom: 1.2rem; }
.cg-badge { display: inline-block; padding: 4px 14px; border-radius: 999px; font-size: .78rem;
  font-weight: 600; letter-spacing: .08em; color: #c4b5fd; border: 1px solid var(--cg-border);
  background: rgba(139, 92, 246, .10); margin-bottom: .9rem; }
.cg-title { font-size: clamp(2.2rem, 5vw, 3.6rem); font-weight: 800; letter-spacing: .06em; margin: 0;
  line-height: 1.1; background: linear-gradient(90deg, #a78bfa 0%, #60a5fa 50%, #22d3ee 100%);
  -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent; }
.cg-tagline { font-size: 1.25rem; font-weight: 600; color: var(--cg-text); margin-top: .6rem; }
.cg-tagline span { color: #a78bfa; }
.cg-subtitle { color: var(--cg-muted); font-size: 1rem; margin-top: .35rem; }

/* ---------- Cards ---------- */
.cg-card { background: linear-gradient(180deg, var(--cg-card2), var(--cg-card));
  border: 1px solid var(--cg-border); border-radius: 18px; padding: 1.1rem 1.2rem;
  box-shadow: 0 10px 30px rgba(0, 0, 0, .35); margin-bottom: .8rem; }
.cg-card h4 { margin: 0 0 .5rem 0; color: var(--cg-text); font-size: 1rem; }
.cg-card p, .cg-card li { color: var(--cg-muted); font-size: .9rem; margin: .2rem 0; }
.cg-feature { display: flex; gap: .6rem; align-items: flex-start; padding: .35rem 0; }
.cg-feature b { color: var(--cg-text); font-size: .9rem; }
.cg-feature small { color: var(--cg-muted); display: block; font-size: .8rem; }

/* ---------- Stat cards ---------- */
.cg-stat { background: linear-gradient(180deg, var(--cg-card2), var(--cg-card)); border-radius: 16px;
  border: 1px solid var(--cg-border); padding: 1rem 1.1rem; box-shadow: 0 8px 24px rgba(0,0,0,.3); }
.cg-stat .label { color: var(--cg-muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .08em; }
.cg-stat .value { font-size: 2rem; font-weight: 800; margin-top: .2rem;
  background: linear-gradient(90deg, #a78bfa, #60a5fa); -webkit-background-clip: text;
  background-clip: text; -webkit-text-fill-color: transparent; }

/* ---------- Buttons ---------- */
.stButton > button, .stDownloadButton > button {
  border-radius: 12px; border: 1px solid var(--cg-border); background: var(--cg-card2);
  color: var(--cg-text); font-weight: 600; transition: all .2s ease; }
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: var(--cg-purple); box-shadow: 0 0 22px rgba(139, 92, 246, .35);
  transform: translateY(-1px); color: #fff; }
.stButton > button[kind="primary"], [data-testid="stBaseButton-primary"] {
  background: linear-gradient(90deg, #7c3aed, #2563eb) !important; border: none !important; color: #fff !important; }

/* ---------- Inputs ---------- */
.stTextArea textarea { font-family: 'JetBrains Mono', Consolas, monospace !important;
  font-size: 13.5px !important; background: #0a0f1f !important; border-radius: 14px !important;
  line-height: 1.55 !important; }
[data-testid="stFileUploader"] section { background: rgba(18, 26, 51, .6); border-radius: 14px;
  border: 1px dashed var(--cg-border); }

/* ---------- Tabs ---------- */
.stTabs [data-baseweb="tab-list"] { gap: 6px; background: rgba(18, 26, 51, .75); padding: 6px;
  border-radius: 14px; border: 1px solid var(--cg-border); flex-wrap: wrap; }
.stTabs [data-baseweb="tab"] { border-radius: 10px; padding: 8px 14px; height: auto; }
.stTabs [aria-selected="true"] { background: linear-gradient(90deg, rgba(124,58,237,.45), rgba(37,99,235,.45)); }
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] { display: none; }

/* ---------- Expanders ---------- */
[data-testid="stExpander"] details { border: 1px solid var(--cg-border); border-radius: 14px;
  background: rgba(18, 26, 51, .65); }

/* ---------- Severity pills ---------- */
.cg-pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: .75rem;
  font-weight: 700; margin-right: 6px; border: 1px solid; }

/* ---------- Highlighted code (Pygments) ---------- */
.cg-code { background: #0a0f1f; border: 1px solid var(--cg-border); border-radius: 14px;
  padding: .8rem 1rem; overflow-x: auto; max-height: 460px; overflow-y: auto; }
.cg-code pre { margin: 0; font-family: 'JetBrains Mono', Consolas, monospace; font-size: 13px;
  line-height: 1.55; background: transparent !important; }

/* ---------- Score ring ---------- */
.cg-ring { width: 190px; height: 190px; border-radius: 50%; margin: .5rem auto; display: grid;
  place-items: center; box-shadow: 0 0 40px rgba(139, 92, 246, .35); }
.cg-ring-inner { width: 150px; height: 150px; border-radius: 50%; background: var(--cg-bg);
  display: flex; flex-direction: column; align-items: center; justify-content: center; }
.cg-ring-inner .num { font-size: 3rem; font-weight: 800; color: #fff; line-height: 1; }
.cg-ring-inner .out { color: var(--cg-muted); font-size: .85rem; }
.cg-grade { text-align: center; font-weight: 700; font-size: 1.1rem; margin-top: .4rem; }

/* ---------- Loader ---------- */
.cg-loader { display: flex; flex-direction: column; align-items: center; gap: 1rem; padding: 2.2rem;
  border: 1px solid var(--cg-border); border-radius: 18px; background: rgba(18, 26, 51, .7); }
.cg-spinner { width: 64px; height: 64px; border-radius: 50%;
  background: conic-gradient(from 0deg, #8b5cf6, #3b82f6, #22d3ee, transparent 75%);
  -webkit-mask: radial-gradient(farthest-side, transparent calc(100% - 7px), #000 0);
  mask: radial-gradient(farthest-side, transparent calc(100% - 7px), #000 0);
  animation: cg-spin 1s linear infinite; }
@keyframes cg-spin { to { transform: rotate(360deg); } }
.cg-loader .t { color: var(--cg-text); font-weight: 600; }
.cg-loader .s { color: var(--cg-muted); font-size: .85rem; }

.cg-footer { text-align: center; color: var(--cg-muted); font-size: .8rem; padding: 2rem 0 1rem; }
.cg-section-title { font-size: 1.35rem; font-weight: 700; margin: 1.4rem 0 .8rem; color: var(--cg-text); }

/* ---------- Main navigation (two modules) ---------- */
.st-key-mainnav [role="radiogroup"] { justify-content: center; gap: 10px; flex-wrap: wrap; }
.st-key-mainnav label[data-baseweb="radio"] { padding: 10px 22px; border-radius: 14px; margin: 0;
  border: 1px solid var(--cg-border); background: var(--cg-card2); transition: all .2s ease; }
.st-key-mainnav label[data-baseweb="radio"] > div:first-of-type { display: none; }
.st-key-mainnav label[data-baseweb="radio"]:hover { border-color: var(--cg-purple); }
.st-key-mainnav label[data-baseweb="radio"]:has(input:checked) {
  background: linear-gradient(90deg, rgba(124,58,237,.55), rgba(37,99,235,.55));
  border-color: transparent; box-shadow: 0 0 24px rgba(139, 92, 246, .35); }
.st-key-mainnav label[data-baseweb="radio"] p { font-weight: 700; font-size: 1rem; }

/* ---------- PromptShield ---------- */
.ps-banner { display: flex; align-items: center; gap: 1rem; padding: 1rem 1.2rem; border-radius: 16px;
  border: 1px solid; margin: .4rem 0 1rem; }
.ps-dot { width: 14px; height: 14px; border-radius: 50%; flex: 0 0 14px; animation: ps-pulse 1.8s ease-in-out infinite; }
@keyframes ps-pulse { 50% { opacity: .45; } }
.ps-title { font-weight: 800; font-size: 1.1rem; color: #fff; }
.ps-detail { color: var(--cg-muted); font-size: .9rem; margin-top: .15rem; }
.ps-chip { display: inline-block; padding: 3px 12px; border-radius: 999px; font-size: .8rem; font-weight: 700;
  border: 1px solid; }
.ps-title-big { font-size: clamp(1.8rem, 4vw, 2.6rem); font-weight: 800; letter-spacing: .06em; margin: 0;
  background: linear-gradient(90deg, #22d3ee, #60a5fa, #a78bfa); -webkit-background-clip: text;
  background-clip: text; -webkit-text-fill-color: transparent; text-align: center; }
.ps-sub { text-align: center; color: var(--cg-muted); margin: .3rem 0 1rem; }
</style>
"""
