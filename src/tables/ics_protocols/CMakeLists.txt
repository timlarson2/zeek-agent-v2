# Copyright (c) 2026 by HIS Corp / Zeek Project. See LICENSE for details.

target_sources(zeek-agent PRIVATE ics_protocols.test.cc)

if ( HAVE_LINUX )
    target_sources(zeek-agent PRIVATE ics_protocols.linux.cc)
endif ()

if ( HAVE_WINDOWS )
    target_sources(zeek-agent PRIVATE ics_protocols.windows.cc)
endif ()
