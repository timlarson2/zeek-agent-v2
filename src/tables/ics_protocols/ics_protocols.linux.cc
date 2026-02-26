// Copyright (c) 2026 by HIS Corp / Zeek Project. See LICENSE for details.
//
// Linux implementation of ICS/SCADA protocol monitoring tables.
//
// ICS Protocol Events:
//   Monitors /proc/net/tcp for connections to known ICS ports and
//   generates events when new connections appear or existing ones
//   transition state. Future enhancement: eBPF-based packet capture
//   for application-layer protocol parsing.
//
// ICS Connections:
//   Reads /proc/net/tcp to build a snapshot of active ICS connections.
//
// Created:  2026/02/26
// Author:   EE-24 Phase 7: Zeek Agent ICS Protocol Hooks

#include "ics_protocols.h"

#include "core/database.h"
#include "core/logger.h"

#include <pfs/procfs.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <set>
#include <sstream>
#include <string>

namespace zeek::agent::table {

// ---- Utility: format IP from /proc/net/tcp hex ----

static std::string formatIPv4(uint32_t addr) {
    char buf[INET_ADDRSTRLEN];
    struct in_addr in;
    in.s_addr = addr;
    inet_ntop(AF_INET, &in, buf, sizeof(buf));
    return buf;
}

// ---- TCP state names (from /proc/net/tcp) ----

static std::string tcpStateName(int state) {
    switch ( state ) {
        case 1: return "ESTABLISHED";
        case 2: return "SYN_SENT";
        case 3: return "SYN_RECV";
        case 4: return "FIN_WAIT1";
        case 5: return "FIN_WAIT2";
        case 6: return "TIME_WAIT";
        case 7: return "CLOSE";
        case 8: return "CLOSE_WAIT";
        case 9: return "LAST_ACK";
        case 10: return "LISTEN";
        case 11: return "CLOSING";
        default: return "UNKNOWN";
    }
}

// ========================================================================
// ICS Protocol Events — Linux Implementation
// ========================================================================

class ICSProtocolEventsLinux : public ICSProtocolEventsCommon {
public:
    Init init() override;
    void activate() override;
    void deactivate() override;
    void poll() override;

private:
    // Track previously seen connections to detect new ones
    struct ConnectionKey {
        std::string local_addr;
        int64_t local_port;
        std::string remote_addr;
        int64_t remote_port;

        bool operator<(const ConnectionKey& other) const {
            if ( local_addr != other.local_addr ) return local_addr < other.local_addr;
            if ( local_port != other.local_port ) return local_port < other.local_port;
            if ( remote_addr != other.remote_addr ) return remote_addr < other.remote_addr;
            return remote_port < other.remote_port;
        }
    };

    std::set<ConnectionKey> _known_connections;
    bool _active = false;
};

namespace {
database::RegisterTable<ICSProtocolEventsLinux> _ics_events;
}

Table::Init ICSProtocolEventsLinux::init() {
    // ICS protocol monitoring is available on all Linux systems
    // that have /proc/net/tcp accessible
    try {
        pfs::procfs pfs;
        auto tcp = pfs.get_net().get_tcp();
        return Init::Available;
    }
    catch ( ... ) {
        logger()->warn("ics_protocol_events: /proc/net/tcp not accessible");
        return Init::PermanentlyUnavailable;
    }
}

void ICSProtocolEventsLinux::activate() {
    _active = true;
    _known_connections.clear();
    logger()->info("ics_protocol_events: activated, monitoring ICS ports "
                   "(502, 20000, 44818, 102, 4840)");
}

void ICSProtocolEventsLinux::deactivate() {
    _active = false;
    _known_connections.clear();
    logger()->info("ics_protocol_events: deactivated");
}

void ICSProtocolEventsLinux::poll() {
    if ( ! _active )
        return;

    if ( usesMockData() ) {
        // Generate deterministic mock ICS events for testing
        newEvent({
            Value(systemTime()),                    // time
            Value(std::string("MODBUS_TCP")),       // protocol
            Value(std::string("10.0.1.100")),       // src_addr
            Value(std::string("10.0.1.50")),        // dst_addr
            Value(int64_t(49152)),                   // src_port
            Value(int64_t(502)),                     // dst_port
            Value(std::string("request")),           // direction
            Value(int64_t(3)),                       // function_code (read holding registers)
            Value(int64_t(0)),                       // register_addr
            Value(int64_t(10)),                      // quantity
            Value(int64_t(1)),                       // unit_id
            Value(int64_t(12)),                      // payload_size
            Value(std::string("success")),           // status
            Value(std::string("")),                  // error_detail
            Value(int64_t(1234)),                    // pid
            Value(std::string("modbus_master")),     // process
        });
        return;
    }

    try {
        pfs::procfs pfs;
        auto tcp_entries = pfs.get_net().get_tcp();
        std::set<ConnectionKey> current_connections;

        for ( const auto& entry : tcp_entries ) {
            auto local_port = static_cast<int64_t>(entry.local_port);
            auto remote_port = static_cast<int64_t>(entry.remote_port);

            // Check if either port is a known ICS protocol port
            std::string protocol;
            if ( isICSPort(local_port) )
                protocol = classifyICSPort(local_port);
            else if ( isICSPort(remote_port) )
                protocol = classifyICSPort(remote_port);
            else
                continue; // Not an ICS connection

            // Skip LISTEN state (no active communication yet)
            if ( entry.state == 10 )
                continue;

            auto local_addr = formatIPv4(entry.local_ip);
            auto remote_addr = formatIPv4(entry.remote_ip);

            ConnectionKey key{local_addr, local_port, remote_addr, remote_port};
            current_connections.insert(key);

            // Only emit event for newly observed connections
            if ( _known_connections.count(key) == 0 ) {
                // Determine direction: if local port is the ICS port, we're the server
                auto direction = isICSPort(local_port) ? "response" : "request";

                // Try to get process info for this connection
                int64_t pid = 0;
                std::string process_name;

                try {
                    auto inode = entry.inode;
                    for ( const auto& p : pfs.get_processes() ) {
                        try {
                            auto fds = p.get_fds();
                            for ( const auto& fd : fds ) {
                                if ( fd.get_target().find(std::to_string(inode)) != std::string::npos ) {
                                    pid = static_cast<int64_t>(p.id());
                                    process_name = p.get_comm();
                                    break;
                                }
                            }
                            if ( pid > 0 ) break;
                        }
                        catch ( ... ) {
                            continue;
                        }
                    }
                }
                catch ( ... ) {
                    // Process lookup failed — not critical
                }

                newEvent({
                    Value(systemTime()),                    // time
                    Value(protocol),                        // protocol
                    Value(local_addr),                      // src_addr
                    Value(remote_addr),                     // dst_addr
                    Value(local_port),                      // src_port
                    Value(remote_port),                     // dst_port
                    Value(std::string(direction)),           // direction
                    Value(int64_t(0)),                       // function_code (needs DPI)
                    Value(int64_t(0)),                       // register_addr (needs DPI)
                    Value(int64_t(0)),                       // quantity (needs DPI)
                    Value(int64_t(0)),                       // unit_id (needs DPI)
                    Value(int64_t(0)),                       // payload_size
                    Value(std::string("success")),           // status
                    Value(std::string("")),                  // error_detail
                    Value(pid),                              // pid
                    Value(process_name),                     // process
                });
            }
        }

        // Update known connections for next poll cycle
        _known_connections = std::move(current_connections);
    }
    catch ( std::system_error& e ) {
        logger()->warn("ics_protocol_events: failed to read /proc/net/tcp: {}", e.what());
    }
    catch ( std::runtime_error& e ) {
        logger()->warn("ics_protocol_events: error during poll: {}", e.what());
    }
}

// ========================================================================
// ICS Connections — Linux Implementation
// ========================================================================

class ICSConnectionsLinux : public ICSConnectionsCommon {
public:
    std::vector<std::vector<Value>> snapshot(const std::vector<table::Argument>& args) override;
};

namespace {
database::RegisterTable<ICSConnectionsLinux> _ics_connections;
}

std::vector<std::vector<Value>> ICSConnectionsLinux::snapshot(const std::vector<table::Argument>& args) {
    std::vector<std::vector<Value>> rows;

    if ( usesMockData() ) {
        // Return deterministic mock data for testing
        rows.push_back({
            Value(std::string("MODBUS_TCP")),        // protocol
            Value(std::string("10.0.1.100")),        // local_addr
            Value(std::string("10.0.1.50")),         // remote_addr
            Value(int64_t(49152)),                    // local_port
            Value(int64_t(502)),                      // remote_port
            Value(std::string("ESTABLISHED")),        // state
            Value(std::string("client")),             // direction
            Value(int64_t(1234)),                     // pid
            Value(std::string("modbus_master")),      // process
            Value(systemTime()),                      // first_seen
            Value(int64_t(150)),                      // packets_in
            Value(int64_t(145)),                      // packets_out
        });
        rows.push_back({
            Value(std::string("DNP3")),               // protocol
            Value(std::string("10.0.2.10")),          // local_addr
            Value(std::string("10.0.2.200")),         // remote_addr
            Value(int64_t(50001)),                     // local_port
            Value(int64_t(20000)),                     // remote_port
            Value(std::string("ESTABLISHED")),         // state
            Value(std::string("client")),              // direction
            Value(int64_t(5678)),                      // pid
            Value(std::string("dnp3_master")),         // process
            Value(systemTime()),                       // first_seen
            Value(int64_t(200)),                       // packets_in
            Value(int64_t(180)),                       // packets_out
        });
        return rows;
    }

    try {
        pfs::procfs pfs;
        auto tcp_entries = pfs.get_net().get_tcp();

        for ( const auto& entry : tcp_entries ) {
            auto local_port = static_cast<int64_t>(entry.local_port);
            auto remote_port = static_cast<int64_t>(entry.remote_port);

            // Classify by port
            std::string protocol;
            std::string direction;
            if ( isICSPort(local_port) ) {
                protocol = classifyICSPort(local_port);
                direction = "server";
            }
            else if ( isICSPort(remote_port) ) {
                protocol = classifyICSPort(remote_port);
                direction = "client";
            }
            else {
                continue; // Not an ICS connection
            }

            auto local_addr = formatIPv4(entry.local_ip);
            auto remote_addr = formatIPv4(entry.remote_ip);
            auto state = tcpStateName(entry.state);

            // Process lookup
            int64_t pid = 0;
            std::string process_name;

            try {
                auto inode = entry.inode;
                for ( const auto& p : pfs.get_processes() ) {
                    try {
                        auto fds = p.get_fds();
                        for ( const auto& fd : fds ) {
                            if ( fd.get_target().find(std::to_string(inode)) != std::string::npos ) {
                                pid = static_cast<int64_t>(p.id());
                                process_name = p.get_comm();
                                break;
                            }
                        }
                        if ( pid > 0 ) break;
                    }
                    catch ( ... ) {
                        continue;
                    }
                }
            }
            catch ( ... ) {
                // Process lookup failed
            }

            rows.push_back({
                Value(protocol),                         // protocol
                Value(local_addr),                       // local_addr
                Value(remote_addr),                      // remote_addr
                Value(local_port),                       // local_port
                Value(remote_port),                      // remote_port
                Value(state),                            // state
                Value(direction),                        // direction
                Value(pid),                              // pid
                Value(process_name),                     // process
                Value(systemTime()),                     // first_seen (approximation)
                Value(int64_t(0)),                       // packets_in (needs netstat -s)
                Value(int64_t(0)),                       // packets_out (needs netstat -s)
            });
        }
    }
    catch ( std::system_error& e ) {
        logger()->warn("ics_connections: failed to read /proc/net/tcp: {}", e.what());
    }
    catch ( std::runtime_error& e ) {
        logger()->warn("ics_connections: error: {}", e.what());
    }

    return rows;
}

} // namespace zeek::agent::table
