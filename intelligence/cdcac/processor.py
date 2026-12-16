import hashlib
import json

from gateway.features.window_engine import utc_string

from intelligence.cdcac.engine import CDCACEngine


class CorrelationProcessor:

    def __init__(self, configuration):

        self.configuration = configuration

        self.engine = CDCACEngine(configuration)

    def process(
        self,
        evidence,
        zeek_session,
        suricata_session,
        now
    ):

        observations = evidence["observations"]

        communications = evidence["communications"]

        result = self.engine.correlate(
            observations,
            communications
        )

        graph = result["graph"]

        nodes = [
            data["observation"].to_dict()
            for _, data in graph.nodes(data=True)
        ]

        edges = [
            {
                "source": source,
                "destination": destination,
                **data
            }
            for source, destination, data
            in graph.edges(data=True)
        ]

        chains = [
            chain.to_dict()
            for chain in result["chains"]
        ]

        generated_at = utc_string(now)

        identity = [
            zeek_session,
            suricata_session,
            self.configuration["algorithm_version"],
            generated_at
        ]

        snapshot_id = hashlib.sha256(
            json.dumps(identity).encode()
        ).hexdigest()

        return {
            "snapshot_id": snapshot_id,

            "capture_session": zeek_session,

            "suricata_session": suricata_session,

            "algorithm_version": self.configuration[
                "algorithm_version"
            ],

            "generated_at": generated_at,

            "status": evidence["status"],

            "node_count": result["node_count"],

            "edge_count": result["edge_count"],

            "chain_count": len(chains),

            "alert_candidate_count": len(
                result["alert_candidates"]
            ),

            "maximum_propagation_score": max(
                (
                    chain.propagation_score
                    for chain in result["chains"]
                ),
                default=None
            ),

            "nodes": nodes,

            "edges": edges,

            "chains": chains,

            "communication_evidence": [
                item.to_dict()
                for item in communications
            ],

            "evidence_provenance": evidence["provenance"],

            "automatic_quarantine": False
        }
