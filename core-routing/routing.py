"""Generate the routing section for the final egress Xray instance (NL first outbound)."""
import json
from pathlib import Path


def routing(sites):
    local = sites["local"]
    diagnostics = sites["diagnostics"]
    nl = list(dict.fromkeys(sites["ProxySites"] + sites["additionalNL"] + diagnostics))
    ru = [site for site in sites["DirectSites"] if site not in {*local, *nl}]
    return {"domainStrategy": "IPIfNonMatch", "rules": [
        {"type": "field", "domain": local, "outboundTag": "block"},
        {"type": "field", "ip": ["geoip:private", "100.64.0.0/10", "224.0.0.0/4", "ff00::/8"], "outboundTag": "block"},
        {"type": "field", "domain": nl, "outboundTag": "nl-v6"},
        {"type": "field", "domain": ru, "outboundTag": "ru-v4"},
        {"type": "field", "ip": ["geoip:ru"], "outboundTag": "ru-v4"},
    ]}


if __name__ == "__main__":
    data = json.loads(Path(__file__).with_name("sites.json").read_text())
    print(json.dumps(routing(data), indent=2))
