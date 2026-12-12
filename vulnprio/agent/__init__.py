"""Optional exploit-evidence research agent (--agent).

The agent researches public exploit evidence for the top findings and adds an
exploit-maturity label with cited evidence to the report. It never changes a finding's
tier or rank. Modules that import LangGraph are loaded only when --agent is used, so the
rest of vulnprio works without the "agent" extra installed.
"""
