// Copyright (c) 2026 by HIS Corp / Zeek Project. See LICENSE for details.

#include "ics_protocols.h"

#include "autogen/config.h"
#include "util/fmt.h"
#include "util/testing.h"

using namespace zeek::agent;

// ---- ICS Protocol Events Table Tests ----

TEST_CASE_FIXTURE(test::TableFixture, "ics_protocol_events" * doctest::test_suite("Tables")) {
    useTable("ics_protocol_events");

    // With mock data enabled (default in test fixture), we should get
    // deterministic ICS protocol events.
    auto result = query("SELECT protocol, src_addr, dst_addr, src_port, dst_port, "
                        "direction, function_code, status, pid, process "
                        "FROM ics_protocol_events");

    REQUIRE(result.rows.size() >= 1);
    CHECK_EQ(result.get<std::string>(0, "protocol"), std::string("MODBUS_TCP"));
    CHECK_EQ(result.get<std::string>(0, "src_addr"), std::string("10.0.1.100"));
    CHECK_EQ(result.get<std::string>(0, "dst_addr"), std::string("10.0.1.50"));
    CHECK_EQ(result.get<int64_t>(0, "src_port"), 49152);
    CHECK_EQ(result.get<int64_t>(0, "dst_port"), 502);
    CHECK_EQ(result.get<std::string>(0, "direction"), std::string("request"));
    CHECK_EQ(result.get<int64_t>(0, "function_code"), 3);
    CHECK_EQ(result.get<std::string>(0, "status"), std::string("success"));
    CHECK_EQ(result.get<int64_t>(0, "pid"), 1234);
    CHECK_EQ(result.get<std::string>(0, "process"), std::string("modbus_master"));
}

// ---- ICS Connections Table Tests ----

TEST_CASE_FIXTURE(test::TableFixture, "ics_connections" * doctest::test_suite("Tables")) {
    useTable("ics_connections");

    // With mock data, we should get two deterministic connections:
    // one Modbus TCP and one DNP3.
    auto result = query("SELECT protocol, local_addr, remote_addr, local_port, "
                        "remote_port, state, direction, pid, process "
                        "FROM ics_connections");

    REQUIRE_EQ(result.rows.size(), 2);

    // First row: Modbus TCP connection
    CHECK_EQ(result.get<std::string>(0, "protocol"), std::string("MODBUS_TCP"));
    CHECK_EQ(result.get<std::string>(0, "local_addr"), std::string("10.0.1.100"));
    CHECK_EQ(result.get<std::string>(0, "remote_addr"), std::string("10.0.1.50"));
    CHECK_EQ(result.get<int64_t>(0, "local_port"), 49152);
    CHECK_EQ(result.get<int64_t>(0, "remote_port"), 502);
    CHECK_EQ(result.get<std::string>(0, "state"), std::string("ESTABLISHED"));
    CHECK_EQ(result.get<std::string>(0, "direction"), std::string("client"));
    CHECK_EQ(result.get<int64_t>(0, "pid"), 1234);
    CHECK_EQ(result.get<std::string>(0, "process"), std::string("modbus_master"));

    // Second row: DNP3 connection
    CHECK_EQ(result.get<std::string>(1, "protocol"), std::string("DNP3"));
    CHECK_EQ(result.get<std::string>(1, "local_addr"), std::string("10.0.2.10"));
    CHECK_EQ(result.get<std::string>(1, "remote_addr"), std::string("10.0.2.200"));
    CHECK_EQ(result.get<int64_t>(1, "local_port"), 50001);
    CHECK_EQ(result.get<int64_t>(1, "remote_port"), 20000);
    CHECK_EQ(result.get<std::string>(1, "state"), std::string("ESTABLISHED"));
    CHECK_EQ(result.get<std::string>(1, "direction"), std::string("client"));
    CHECK_EQ(result.get<int64_t>(1, "pid"), 5678);
    CHECK_EQ(result.get<std::string>(1, "process"), std::string("dnp3_master"));
}

// ---- ICS Port Classification Tests ----

TEST_CASE_FIXTURE(test::TableFixture, "ics_port_classification" * doctest::test_suite("Tables")) {
    using namespace zeek::agent::table;

    // Verify port classification is correct
    CHECK_EQ(classifyICSPort(502), std::string("MODBUS_TCP"));
    CHECK_EQ(classifyICSPort(20000), std::string("DNP3"));
    CHECK_EQ(classifyICSPort(44818), std::string("ETHERNET_IP"));
    CHECK_EQ(classifyICSPort(102), std::string("IEC61850"));
    CHECK_EQ(classifyICSPort(4840), std::string("OPC_UA"));
    CHECK_EQ(classifyICSPort(80), std::string(""));
    CHECK_EQ(classifyICSPort(443), std::string(""));

    // Verify isICSPort
    CHECK(isICSPort(502));
    CHECK(isICSPort(20000));
    CHECK(isICSPort(44818));
    CHECK(isICSPort(102));
    CHECK(isICSPort(4840));
    CHECK_FALSE(isICSPort(80));
    CHECK_FALSE(isICSPort(443));
    CHECK_FALSE(isICSPort(22));
    CHECK_FALSE(isICSPort(0));
}

// ---- ICS Connections with WHERE filter ----

TEST_CASE_FIXTURE(test::TableFixture, "ics_connections_filtered" * doctest::test_suite("Tables")) {
    useTable("ics_connections");

    // Filter for only Modbus connections
    auto result = query("SELECT protocol, remote_port FROM ics_connections "
                        "WHERE protocol = 'MODBUS_TCP'");

    REQUIRE_EQ(result.rows.size(), 1);
    CHECK_EQ(result.get<std::string>(0, "protocol"), std::string("MODBUS_TCP"));
    CHECK_EQ(result.get<int64_t>(0, "remote_port"), 502);
}
