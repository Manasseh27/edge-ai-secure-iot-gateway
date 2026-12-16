from collections import defaultdict

import networkx as nx

from intelligence.cdcac.schema import (
    CorrelationChain,
    parse_time
)

from intelligence.cdcac.propagation import (
    PropagationScorer
)


class CDCACEngine:

    def __init__(self, configuration):

        self.configuration = configuration

        self.correlation = configuration["correlation"]

        self.minimum_risk = self.correlation[
            "minimum_device_risk"
        ]

        self.temporal_window = self.correlation[
            "temporal_window_seconds"
        ]

        self.minimum_depth = self.correlation[
            "minimum_chain_depth"
        ]

        self.maximum_depth = self.correlation[
            "maximum_chain_depth"
        ]

        if not 0 <= self.minimum_risk < 100:
            raise ValueError("Invalid risk threshold")

        if self.temporal_window <= 0:
            raise ValueError("Invalid temporal window")

        if not 2 <= self.minimum_depth <= self.maximum_depth:
            raise ValueError("Invalid chain depth limits")

        self.scorer = PropagationScorer(
            configuration["propagation"]
        )

    def build_graph(
        self,
        observations,
        communications
    ):

        graph = nx.DiGraph()

        qualified = sorted(
            (
                item for item in observations
                if item.risk_score > self.minimum_risk
            ),
            key=lambda item: parse_time(item.timestamp)
        )

        communication_index = defaultdict(list)

        for evidence in communications:

            key = (
                evidence.capture_session,
                evidence.source_device,
                evidence.destination_device
            )

            communication_index[key].append(evidence)

        for observation in qualified:

            if observation.observation_id in graph:
                raise ValueError("Duplicate observation ID")

            graph.add_node(
                observation.observation_id,
                observation=observation
            )

        for index, first in enumerate(qualified):

            first_time = parse_time(first.timestamp)

            for second in qualified[index + 1:]:

                second_time = parse_time(second.timestamp)

                gap = (
                    second_time - first_time
                ).total_seconds()

                if gap > self.temporal_window:
                    break

                if gap <= 0:
                    continue

                if first.device_id == second.device_id:
                    continue

                if (
                    first.capture_session
                    != second.capture_session
                ):
                    continue

                key = (
                    first.capture_session,
                    second.device_id,
                    first.device_id
                )

                matching = []

                for evidence in communication_index[key]:

                    evidence_time = parse_time(
                        evidence.timestamp
                    )

                    if not first_time <= evidence_time <= second_time:
                        continue

                    if (
                        self.correlation[
                            "require_protocol_evidence"
                        ]
                        and not evidence.protocol_evidence
                    ):
                        continue

                    matching.append(evidence)

                if (
                    self.correlation[
                        "require_communication_evidence"
                    ]
                    and not matching
                ):
                    continue

                graph.add_edge(
                    first.observation_id,
                    second.observation_id,

                    time_gap_seconds=gap,

                    evidence_ids=sorted({
                        item.evidence_id
                        for item in matching
                    }),

                    protocols=sorted({
                        item.protocol
                        for item in matching
                    })
                )

        if not nx.is_directed_acyclic_graph(graph):
            raise RuntimeError("Invalid correlation graph")

        return graph

    def find_chains(self, graph):

        chains = {}

        def visit(path, devices):

            if len(path) >= self.minimum_depth:

                first = graph.nodes[path[0]][
                    "observation"
                ]

                last = graph.nodes[path[-1]][
                    "observation"
                ]

                spread = (
                    parse_time(last.timestamp)
                    - parse_time(first.timestamp)
                ).total_seconds()

                evidence_ids = set()

                for source, destination in zip(
                    path,
                    path[1:]
                ):

                    evidence_ids.update(
                        graph.edges[source, destination][
                            "evidence_ids"
                        ]
                    )

                propagation = self.scorer.calculate(
                    len(devices),
                    spread
                )

                chain = CorrelationChain(
                    observation_ids=tuple(path),

                    device_ids=tuple(devices),

                    evidence_ids=tuple(
                        sorted(evidence_ids)
                    ),

                    depth=len(devices),

                    time_spread_seconds=spread,

                    raw_propagation_score=propagation[
                        "raw_score"
                    ],

                    propagation_score=propagation[
                        "score"
                    ],

                    alert_candidate=propagation[
                        "alert_candidate"
                    ]
                )

                key = tuple(devices)

                existing = chains.get(key)

                if (
                    existing is None
                    or chain.raw_propagation_score
                    > existing.raw_propagation_score
                ):

                    chains[key] = chain

            if len(path) >= self.maximum_depth:
                return

            for successor in graph.successors(path[-1]):

                observation = graph.nodes[successor][
                    "observation"
                ]

                if observation.device_id in devices:
                    continue

                visit(
                    path + [successor],
                    devices + [observation.device_id]
                )

        for node in graph.nodes:

            observation = graph.nodes[node][
                "observation"
            ]

            visit(
                [node],
                [observation.device_id]
            )

        return sorted(
            chains.values(),
            key=lambda chain: (
                -chain.depth,
                -chain.raw_propagation_score
            )
        )

    def correlate(
        self,
        observations,
        communications
    ):

        graph = self.build_graph(
            observations,
            communications
        )

        chains = self.find_chains(graph)

        return {
            "graph": graph,
            "chains": chains,

            "node_count": graph.number_of_nodes(),

            "edge_count": graph.number_of_edges(),

            "alert_candidates": [
                chain
                for chain in chains
                if chain.alert_candidate
            ]
        }
