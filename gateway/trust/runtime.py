import re
import subprocess

from gateway.trust.evidence import (
    EvidenceError,
    SecurityBinding
)


REQUIRED_COMPONENTS = (
    "zeek",
    "suricata",
    "ingestion",
    "accounting",
    "features",
    "inference",
    "risk",
    "cdcac"
)

INVOCATION_PATTERN = re.compile(
    r"[0-9a-f]{32}"
)


def read_active_services():

    services = {}

    for component in REQUIRED_COMPONENTS:

        unit = f"edge-gateway-{component}.service"

        try:

            process = subprocess.run(
                [
                    "systemctl",
                    "show",
                    unit,
                    "--property=ActiveState",
                    "--property=InvocationID"
                ],
                capture_output=True,
                text=True,
                timeout=4,
                check=True
            )

        except (
            OSError,
            subprocess.SubprocessError
        ) as error:

            raise EvidenceError(
                f"Service state unavailable: {unit}"
            ) from error

        properties = {}

        for line in process.stdout.splitlines():

            key, separator, value = line.partition("=")

            if separator:

                properties[key] = value

        if properties.get("ActiveState") != "active":

            raise EvidenceError(
                f"Required service inactive: {unit}"
            )

        invocation = properties.get(
            "InvocationID", ""
        )

        if (
            not INVOCATION_PATTERN.fullmatch(invocation)
            or invocation == "0" * 32
        ):

            raise EvidenceError(
                f"Invalid service invocation: {unit}"
            )

        services[component] = invocation

    return services


class RuntimeBindingReader:

    def __init__(
        self,
        model_version,
        risk_policy_version,
        algorithm_version,
        model_verifier,
        services_reader=None
    ):

        self.model_version = model_version

        self.risk_policy_version = risk_policy_version

        self.algorithm_version = algorithm_version

        self.model_verifier = model_verifier

        self.services_reader = (
            services_reader or read_active_services
        )

        self.initial_services = None

    def __call__(self):

        before = dict(self.services_reader())

        if set(before) != set(REQUIRED_COMPONENTS):

            raise EvidenceError(
                "Incomplete runtime service inventory"
            )

        manifest_hash = self.model_verifier()

        after = dict(self.services_reader())

        if before != after:

            raise EvidenceError(
                "Runtime services changed during model verification"
            )

        if self.initial_services is None:

            self.initial_services = dict(after)

        elif after != self.initial_services:

            raise EvidenceError(
                "Runtime service generation changed"
            )

        return SecurityBinding(
            capture_session=after["zeek"],

            suricata_session=after["suricata"],

            model_version=self.model_version,

            model_manifest_sha256=manifest_hash,

            risk_policy_version=self.risk_policy_version,

            algorithm_version=self.algorithm_version
        )
