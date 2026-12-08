# What This Is NOT

Threat Horizon is NOT a SIEM. It does not ingest internal logs, monitor
endpoints, or alert on network activity. That's Splunk/Elastic/Wazuh.

Threat Horizon is an **external intelligence aggregator** — it watches what's
happening OUTSIDE and informs decisions INSIDE. It enriches SIEMs via STIX 2.1
export. The SIEM is the internal eye. Threat Horizon is the external eye.
