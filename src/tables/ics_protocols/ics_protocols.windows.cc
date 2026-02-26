// Copyright (c) 2026 by HIS Corp / Zeek Project. See LICENSE for details.
//
// Windows implementation of ICS/SCADA protocol monitoring tables.
//
// ICS Protocol Events:
//   Uses GetExtendedTcpTable to enumerate TCP connections and detect
//   those on known ICS ports. Generates events for newly observed
//   connections on each poll cycle.
//
// ICS Connections:
//   Snapshot of active ICS-classified TCP connections from the
//   Windows TCP/IP stack via IPHLPAPI.
//
// Created:  2026/02/26
// Author:   EE-24 Phase 7: Zeek Agent ICS Protocol Hooks

#include "ics_protocols.h"

#include "core/database.h"
#include "core/logger.h"
#include "core/table.h"
#include "platform/platform.h"
#include "util/helpers.h"

// These have to remain in this order or the build fails.
// clang-format off
#include <WS2tcpip.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <Psapi.h>
// clang-format on

#include <algorithm>
#include <set>
#include <string>

using namespace zeek::agent::platform::windows;

namespace zeek::agent::table {

// ---- Helper: TCP state name from Windows MIB constant ----

static std::string getTCPStateName(unsigned long state) {
    switch ( state ) {
        case MIB_TCP_STATE_CLOSED: return "CLOSED";
        case MIB_TCP_STATE_LISTEN: return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD: return "SYN_RECV";
        case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING: return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default: return "UNKNOWN";
    }
}

// ---- Helper: get process name from PID ----

static std::string getProcessFromPID(unsigned long pid) {
    if ( pid == 4 )
        return "System";
    else if ( pid == 0 )
        return "System Idle Process";

    HandlePtr process{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
    if ( ! process )
        return {};

    char name[MAX_PATH];
    if ( GetProcessImageFileNameA(process.get(), name, sizeof(name)) == 0 )
        return {};

    return {name};
}

// ========================================================================
// ICS Protocol Events — Windows Implementation
// ========================================================================

class ICSProtocolEventsWindows : public ICSProtocolEventsCommon {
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

    void pollTCPv4();
    void pollTCPv6();

    std::set<ConnectionKey> _known_connections;
    std::set<ConnectionKey> _current_connections;
    bool _active = false;
};

namespace {
database::RegisterTable<ICSProtocolEventsWindows> _ics_events;
}

Table::Init ICSProtocolEventsWindows::init() {
    // ICS protocol monitoring is available on all Windows systems
    // that have the TCP/IP stack accessible via IPHLPAPI
    return Init::Available;
}

void ICSProtocolEventsWindows::activate() {
    _active = true;
    _known_connections.clear();
    logger()->info("ics_protocol_events: activated, monitoring ICS ports "
                   "(502, 20000, 44818, 102, 4840)");
}

void ICSProtocolEventsWindows::deactivate() {
    _active = false;
    _known_connections.clear();
    logger()->info("ics_protocol_events: deactivated");
}

void ICSProtocolEventsWindows::poll() {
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

    _current_connections.clear();

    pollTCPv4();
    pollTCPv6();

    // Update known connections for next poll cycle
    _known_connections = std::move(_current_connections);
}

void ICSProtocolEventsWindows::pollTCPv4() {
    DWORD buffer_size = sizeof(MIB_TCPTABLE_OWNER_MODULE);
    DWORD ret = GetExtendedTcpTable(NULL, &buffer_size, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( (ret != NO_ERROR && ret != ERROR_INSUFFICIENT_BUFFER) || buffer_size < sizeof(MIB_TCPTABLE_OWNER_MODULE) )
        return;

    auto table = makeUniqueArray<char>(buffer_size);
    ret = GetExtendedTcpTable(table.get(), &buffer_size, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( ret != NO_ERROR )
        return;

    char addr_str[16]{};
    auto tcp_table = reinterpret_cast<PMIB_TCPTABLE_OWNER_MODULE>(table.get());

    for ( DWORD i = 0; i < tcp_table->dwNumEntries; i++ ) {
        auto local_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwLocalPort)));
        auto remote_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwRemotePort)));

        // Check if either port is a known ICS protocol port
        std::string protocol;
        if ( isICSPort(local_port) )
            protocol = classifyICSPort(local_port);
        else if ( isICSPort(remote_port) )
            protocol = classifyICSPort(remote_port);
        else
            continue; // Not an ICS connection

        // Skip LISTEN state (no active communication yet)
        if ( tcp_table->table[i].dwState == MIB_TCP_STATE_LISTEN )
            continue;

        auto* ia_local = reinterpret_cast<struct in_addr*>(&tcp_table->table[i].dwLocalAddr);
        inet_ntop(AF_INET, ia_local, addr_str, sizeof(addr_str));
        std::string local_addr(addr_str);

        auto* ia_remote = reinterpret_cast<struct in_addr*>(&tcp_table->table[i].dwRemoteAddr);
        inet_ntop(AF_INET, ia_remote, addr_str, sizeof(addr_str));
        std::string remote_addr(addr_str);

        ConnectionKey key{local_addr, local_port, remote_addr, remote_port};
        _current_connections.insert(key);

        // Only emit event for newly observed connections
        if ( _known_connections.count(key) == 0 ) {
            auto direction = isICSPort(local_port) ? "response" : "request";
            auto pid = static_cast<int64_t>(tcp_table->table[i].dwOwningPid);
            auto process_name = getProcessFromPID(tcp_table->table[i].dwOwningPid);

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
}

void ICSProtocolEventsWindows::pollTCPv6() {
    DWORD buffer_size = sizeof(MIB_TCP6TABLE_OWNER_MODULE);
    DWORD ret = GetExtendedTcpTable(NULL, &buffer_size, FALSE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( (ret != NO_ERROR && ret != ERROR_INSUFFICIENT_BUFFER) || buffer_size < sizeof(MIB_TCP6TABLE_OWNER_MODULE) )
        return;

    auto table = makeUniqueArray<char>(buffer_size);
    ret = GetExtendedTcpTable(table.get(), &buffer_size, FALSE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( ret != NO_ERROR )
        return;

    char addr_str[128]{};
    auto tcp_table = reinterpret_cast<PMIB_TCP6TABLE_OWNER_MODULE>(table.get());

    for ( DWORD i = 0; i < tcp_table->dwNumEntries; i++ ) {
        auto local_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwLocalPort)));
        auto remote_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwRemotePort)));

        std::string protocol;
        if ( isICSPort(local_port) )
            protocol = classifyICSPort(local_port);
        else if ( isICSPort(remote_port) )
            protocol = classifyICSPort(remote_port);
        else
            continue;

        if ( tcp_table->table[i].dwState == MIB_TCP_STATE_LISTEN )
            continue;

        auto* ia_local = reinterpret_cast<struct in6_addr*>(&tcp_table->table[i].ucLocalAddr);
        inet_ntop(AF_INET6, ia_local, addr_str, sizeof(addr_str));
        std::string local_addr(addr_str);

        auto* ia_remote = reinterpret_cast<struct in6_addr*>(&tcp_table->table[i].ucRemoteAddr);
        inet_ntop(AF_INET6, ia_remote, addr_str, sizeof(addr_str));
        std::string remote_addr(addr_str);

        ConnectionKey key{local_addr, local_port, remote_addr, remote_port};
        _current_connections.insert(key);

        if ( _known_connections.count(key) == 0 ) {
            auto direction = isICSPort(local_port) ? "response" : "request";
            auto pid = static_cast<int64_t>(tcp_table->table[i].dwOwningPid);
            auto process_name = getProcessFromPID(tcp_table->table[i].dwOwningPid);

            newEvent({
                Value(systemTime()),
                Value(protocol),
                Value(local_addr),
                Value(remote_addr),
                Value(local_port),
                Value(remote_port),
                Value(std::string(direction)),
                Value(int64_t(0)),
                Value(int64_t(0)),
                Value(int64_t(0)),
                Value(int64_t(0)),
                Value(int64_t(0)),
                Value(std::string("success")),
                Value(std::string("")),
                Value(pid),
                Value(process_name),
            });
        }
    }
}

// ========================================================================
// ICS Connections — Windows Implementation
// ========================================================================

class ICSConnectionsWindows : public ICSConnectionsCommon {
public:
    std::vector<std::vector<Value>> snapshot(const std::vector<table::Argument>& args) override;

private:
    void getTCPv4Connections(std::vector<std::vector<Value>>& rows) const;
    void getTCPv6Connections(std::vector<std::vector<Value>>& rows) const;
};

namespace {
database::RegisterTable<ICSConnectionsWindows> _ics_connections;
}

std::vector<std::vector<Value>> ICSConnectionsWindows::snapshot(const std::vector<table::Argument>& args) {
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

    getTCPv4Connections(rows);
    getTCPv6Connections(rows);
    return rows;
}

void ICSConnectionsWindows::getTCPv4Connections(std::vector<std::vector<Value>>& rows) const {
    DWORD buffer_size = sizeof(MIB_TCPTABLE_OWNER_MODULE);
    DWORD ret = GetExtendedTcpTable(NULL, &buffer_size, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( (ret != NO_ERROR && ret != ERROR_INSUFFICIENT_BUFFER) || buffer_size < sizeof(MIB_TCPTABLE_OWNER_MODULE) )
        return;

    auto table = makeUniqueArray<char>(buffer_size);
    ret = GetExtendedTcpTable(table.get(), &buffer_size, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( ret != NO_ERROR )
        return;

    char addr_str[16]{};
    auto tcp_table = reinterpret_cast<PMIB_TCPTABLE_OWNER_MODULE>(table.get());

    for ( DWORD i = 0; i < tcp_table->dwNumEntries; i++ ) {
        auto local_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwLocalPort)));
        auto remote_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwRemotePort)));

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
            continue;
        }

        auto* ia_local = reinterpret_cast<struct in_addr*>(&tcp_table->table[i].dwLocalAddr);
        inet_ntop(AF_INET, ia_local, addr_str, sizeof(addr_str));
        std::string local_addr(addr_str);

        auto* ia_remote = reinterpret_cast<struct in_addr*>(&tcp_table->table[i].dwRemoteAddr);
        inet_ntop(AF_INET, ia_remote, addr_str, sizeof(addr_str));
        std::string remote_addr(addr_str);

        auto state = getTCPStateName(tcp_table->table[i].dwState);
        auto pid = static_cast<int64_t>(tcp_table->table[i].dwOwningPid);
        auto process_name = getProcessFromPID(tcp_table->table[i].dwOwningPid);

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
            Value(int64_t(0)),                       // packets_in (needs perf counters)
            Value(int64_t(0)),                       // packets_out (needs perf counters)
        });
    }
}

void ICSConnectionsWindows::getTCPv6Connections(std::vector<std::vector<Value>>& rows) const {
    DWORD buffer_size = sizeof(MIB_TCP6TABLE_OWNER_MODULE);
    DWORD ret = GetExtendedTcpTable(NULL, &buffer_size, FALSE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( (ret != NO_ERROR && ret != ERROR_INSUFFICIENT_BUFFER) || buffer_size < sizeof(MIB_TCP6TABLE_OWNER_MODULE) )
        return;

    auto table = makeUniqueArray<char>(buffer_size);
    ret = GetExtendedTcpTable(table.get(), &buffer_size, FALSE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);
    if ( ret != NO_ERROR )
        return;

    char addr_str[128]{};
    auto tcp_table = reinterpret_cast<PMIB_TCP6TABLE_OWNER_MODULE>(table.get());

    for ( DWORD i = 0; i < tcp_table->dwNumEntries; i++ ) {
        auto local_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwLocalPort)));
        auto remote_port = static_cast<int64_t>(ntohs(static_cast<uint16_t>(tcp_table->table[i].dwRemotePort)));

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
            continue;
        }

        auto* ia_local = reinterpret_cast<struct in6_addr*>(&tcp_table->table[i].ucLocalAddr);
        inet_ntop(AF_INET6, ia_local, addr_str, sizeof(addr_str));
        std::string local_addr(addr_str);

        auto* ia_remote = reinterpret_cast<struct in6_addr*>(&tcp_table->table[i].ucRemoteAddr);
        inet_ntop(AF_INET6, ia_remote, addr_str, sizeof(addr_str));
        std::string remote_addr(addr_str);

        auto state = getTCPStateName(tcp_table->table[i].dwState);
        auto pid = static_cast<int64_t>(tcp_table->table[i].dwOwningPid);
        auto process_name = getProcessFromPID(tcp_table->table[i].dwOwningPid);

        rows.push_back({
            Value(protocol),
            Value(local_addr),
            Value(remote_addr),
            Value(local_port),
            Value(remote_port),
            Value(state),
            Value(direction),
            Value(pid),
            Value(process_name),
            Value(systemTime()),
            Value(int64_t(0)),
            Value(int64_t(0)),
        });
    }
}

} // namespace zeek::agent::table
