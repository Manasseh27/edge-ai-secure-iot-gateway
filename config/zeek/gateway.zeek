@load policy/tuning/json-logs
@load base/protocols/conn
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssl
@load policy/misc/stats

redef Site::local_nets = {
    10.10.10.0/24
};

redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 1hr;
redef Stats::report_interval = 10secs;

module EdgeGateway;

export {

    redef enum Log::ID += {
        FLOW_STATS
    };

    const reporting_interval = 5secs &redef;

    type FlowStats: record {

        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        proto: transport_proto &log;

        duration: interval &log;

        orig_pkts: count &log;
        resp_pkts: count &log;

        orig_ip_bytes: count &log;
        resp_ip_bytes: count &log;
    };
}

global tracked_connections: table[string] of conn_id;

global report_flows: event();

event zeek_init()
    {
    Log::create_stream(
        EdgeGateway::FLOW_STATS,
        [
            $columns=FlowStats,
            $path="iot_flow_stats"
        ]
    );

    schedule reporting_interval {
        report_flows()
    };

    print "EDGE_GATEWAY_ZEEK_READY";
    }

event new_connection(c: connection)
    {
    if (
        c$id$orig_h in Site::local_nets ||
        c$id$resp_h in Site::local_nets
    )
        {
        tracked_connections[c$uid] = c$id;
        }
    }

event connection_state_remove(c: connection)
    {
    if (c$uid in tracked_connections)
        {
        delete tracked_connections[c$uid];
        }
    }

event report_flows()
    {
    local stale_connections: set[string];

    for (uid in tracked_connections)
        {
        local id = tracked_connections[uid];

        if (! connection_exists(id))
            {
            add stale_connections[uid];
            next;
            }

        local c = lookup_connection(id);

        if (c$uid != uid)
            {
            add stale_connections[uid];
            next;
            }

        Log::write(
            EdgeGateway::FLOW_STATS,
            [
                $ts=network_time(),
                $uid=c$uid,
                $id=c$id,
                $proto=get_port_transport_proto(
                    c$id$resp_p
                ),
                $duration=c$duration,
                $orig_pkts=c$orig$num_pkts,
                $resp_pkts=c$resp$num_pkts,
                $orig_ip_bytes=c$orig$num_bytes_ip,
                $resp_ip_bytes=c$resp$num_bytes_ip
            ]
        );
        }

    for (uid in stale_connections)
        {
        delete tracked_connections[uid];
        }

    schedule reporting_interval {
        report_flows()
    };
    }
