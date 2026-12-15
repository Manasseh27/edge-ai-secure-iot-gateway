from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]

SOURCE = Path("/etc/suricata/suricata.yaml")

DESTINATION = ROOT / "config/suricata/suricata.yaml"

RULES = ROOT / "config/suricata/rules"

LOG_DIR = ROOT / "logs/suricata"


def main():
    with SOURCE.open() as source:
        config = yaml.safe_load(source)

    config["vars"]["address-groups"]["HOME_NET"] = \
        "[10.10.10.0/24]"

    config["vars"]["address-groups"]["EXTERNAL_NET"] = \
        "!$HOME_NET"

    config["default-log-dir"] = str(LOG_DIR)

    config["default-rule-path"] = str(RULES)

    config["rule-files"] = [
        "gateway.rules"
    ]

    config["af-packet"] = [
        {
            "interface": "mirror0",
            "threads": 2,
            "cluster-id": 97,
            "cluster-type": "cluster_flow",
            "defrag": True,
            "use-mmap": True,
            "tpacket-v3": True
        }
    ]

    config["unix-command"] = {
        "enabled": False
    }

    config["stats"] = {
        "enabled": True,
        "interval": 10
    }

    config["outputs"] = [
        {
            "fast": {
                "enabled": True,
                "filename": "fast.log",
                "append": True
            }
        },
        {
            "eve-log": {
                "enabled": True,
                "filetype": "regular",
                "filename": "eve.json",
                "types": [
                    {
                        "alert": {
                            "metadata": True
                        }
                    },
                    "flow",
                    "http",
                    "dns",
                    "tls",
                    {
                        "stats": {
                            "totals": True,
                            "threads": False
                        }
                    }
                ]
            }
        }
    ]

    DESTINATION.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    with DESTINATION.open("w") as output:
        output.write("%YAML 1.1\n---\n")

        yaml.safe_dump(
            config,
            output,
            sort_keys=False,
            default_flow_style=False
        )

    print("[SUCCESS] Suricata configuration generated")
    print(f"Configuration: {DESTINATION}")
    print(f"Rules: {RULES}")
    print(f"Logs: {LOG_DIR}")


if __name__ == "__main__":
    main()
