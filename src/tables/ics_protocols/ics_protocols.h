// Copyright (c) 2026 by HIS Corp / Zeek Project. See LICENSE for details.
//
// ICS/SCADA protocol monitoring tables for the Zeek Agent.
//
// Provides two tables:
//
//   ics_protocols       EventTable  - streams ICS protocol activity events
//   ics_connections      SnapshotTable - current ICS protocol connections
//
// Supported protocols:
//   - Modbus TCP     (port 502)   - Function codes, register addresses
//   - DNP3           (port 20000) - Data link layer, application objects
//   - EtherNet/IP    (port 44818) - CIP service codes, session handles
//   - IEC 61850 MMS  (port 102)   - MMS PDU types, named variables
//   - OPC UA         (port 4840)  - Service IDs, node operations
//
// These tables feed into the Eagle Eye eRACE HISS simulator for policy
// tree evaluation against ICS traffic baselines.
//
// Created:  2026/02/26
// Author:   EE-24 Phase 7: Zeek Agent ICS Protocol Hooks

#pragma once

#include "core/table.h"

namespace zeek::agent::table {

// ---- Well-known ICS protocol ports ----

constexpr int64_t PORT_MODBUS_TCP = 502;
constexpr int64_t PORT_DNP3 = 20000;
constexpr int64_t PORT_ETHERNET_IP = 44818;
constexpr int64_t PORT_IEC61850_MMS = 102;
constexpr int64_t PORT_OPC_UA = 4840;

// ---- ICS Protocol Events (streaming) ----

/**
 * EventTable that streams ICS/SCADA protocol activity as it is detected
 * on the endpoint's network interfaces. Each event represents a single
 * ICS protocol transaction (request or response).
 *
 * Detection is port-based: any TCP connection to/from a known ICS port
 * is classified as that protocol. Application-layer parsing extracts
 * protocol-specific fields (function codes, register addresses, etc.)
 * when the connection payload is accessible.
 */
class ICSProtocolEventsCommon : public EventTable {
public:
    Schema schema() const override {
        return {
            // clang-format off
            .name = "ics_protocol_events",
            .summary = "ICS/SCADA protocol activity events",
            .description = R"(
                Streams ICS/SCADA protocol transactions detected on the
                endpoint. Each row represents a single protocol operation
                (read, write, command, etc.) observed on a known ICS port.

                Supported protocols: Modbus TCP (502), DNP3 (20000),
                EtherNet/IP (44818), IEC 61850 MMS (102), OPC UA (4840).

                When application-layer parsing is available, protocol-specific
                fields are populated (function_code, register_addr, etc.).
                Otherwise, only connection-level metadata is provided.
                )",
            .platforms = { Platform::Linux, Platform::Windows },
            .columns = {
                {.name = "time",           .type = value::Type::Time,    .summary = "timestamp of the event"},
                {.name = "protocol",       .type = value::Type::Text,    .summary = "ICS protocol name (MODBUS_TCP, DNP3, ETHERNET_IP, IEC61850, OPC_UA)"},
                {.name = "src_addr",       .type = value::Type::Address, .summary = "source IP address"},
                {.name = "dst_addr",       .type = value::Type::Address, .summary = "destination IP address"},
                {.name = "src_port",       .type = value::Type::Count,   .summary = "source port number"},
                {.name = "dst_port",       .type = value::Type::Count,   .summary = "destination port number"},
                {.name = "direction",      .type = value::Type::Text,    .summary = "request or response"},
                {.name = "function_code",  .type = value::Type::Count,   .summary = "protocol function/service code"},
                {.name = "register_addr",  .type = value::Type::Count,   .summary = "register/object address (Modbus/DNP3)"},
                {.name = "quantity",       .type = value::Type::Count,   .summary = "number of registers/points"},
                {.name = "unit_id",        .type = value::Type::Count,   .summary = "Modbus unit ID / DNP3 destination address"},
                {.name = "payload_size",   .type = value::Type::Count,   .summary = "application payload size in bytes"},
                {.name = "status",         .type = value::Type::Text,    .summary = "success, error, or exception"},
                {.name = "error_detail",   .type = value::Type::Text,    .summary = "error/exception detail if status != success"},
                {.name = "pid",            .type = value::Type::Count,   .summary = "process ID holding the socket (if available)"},
                {.name = "process",        .type = value::Type::Text,    .summary = "process name (if available)"},
            }
            // clang-format on
        };
    }
};

// ---- ICS Protocol Connections (snapshot) ----

/**
 * SnapshotTable that returns the current set of ICS/SCADA protocol
 * connections active on the endpoint. Essentially a filtered view of
 * the sockets table, showing only connections to known ICS ports with
 * additional protocol classification metadata.
 */
class ICSConnectionsCommon : public SnapshotTable {
public:
    Schema schema() const override {
        return {
            // clang-format off
            .name = "ics_connections",
            .summary = "active ICS/SCADA protocol connections",
            .description = R"(
                Provides a snapshot of currently active network connections
                to known ICS/SCADA protocol ports. Each row represents one
                TCP/UDP connection that has been classified as an ICS protocol
                based on its port number.

                This table is useful for asset inventory and baseline
                generation — it answers "what ICS devices is this endpoint
                currently talking to?"
                )",
            .platforms = { Platform::Linux, Platform::Windows },
            .columns = {
                {.name = "protocol",       .type = value::Type::Text,    .summary = "ICS protocol name"},
                {.name = "local_addr",     .type = value::Type::Address, .summary = "local IP address"},
                {.name = "remote_addr",    .type = value::Type::Address, .summary = "remote IP address"},
                {.name = "local_port",     .type = value::Type::Count,   .summary = "local port number"},
                {.name = "remote_port",    .type = value::Type::Count,   .summary = "remote port number"},
                {.name = "state",          .type = value::Type::Text,    .summary = "TCP state (ESTABLISHED, etc.)"},
                {.name = "direction",      .type = value::Type::Text,    .summary = "client or server"},
                {.name = "pid",            .type = value::Type::Count,   .summary = "process ID holding the socket"},
                {.name = "process",        .type = value::Type::Text,    .summary = "process name"},
                {.name = "first_seen",     .type = value::Type::Time,    .summary = "when this connection was first observed"},
                {.name = "packets_in",     .type = value::Type::Count,   .summary = "packets received on this connection"},
                {.name = "packets_out",    .type = value::Type::Count,   .summary = "packets sent on this connection"},
            }
            // clang-format on
        };
    }
};

// ---- Utility: classify port to ICS protocol name ----

/**
 * Returns the ICS protocol name for a given port, or empty string if not ICS.
 */
inline std::string classifyICSPort(int64_t port) {
    switch ( port ) {
        case PORT_MODBUS_TCP: return "MODBUS_TCP";
        case PORT_DNP3: return "DNP3";
        case PORT_ETHERNET_IP: return "ETHERNET_IP";
        case PORT_IEC61850_MMS: return "IEC61850";
        case PORT_OPC_UA: return "OPC_UA";
        default: return "";
    }
}

/**
 * Returns true if the given port is a known ICS/SCADA protocol port.
 */
inline bool isICSPort(int64_t port) {
    return port == PORT_MODBUS_TCP || port == PORT_DNP3 ||
           port == PORT_ETHERNET_IP || port == PORT_IEC61850_MMS ||
           port == PORT_OPC_UA;
}

} // namespace zeek::agent::table
