# CMakeLists.txt for PacketSanitizer Wireshark epan plugin
#
# Drop this directory (with all source files and PacketSanitizer-Logo.png)
# into:
#   <wireshark-src>/plugins/epan/packetsanitizer/
#
# Then re-run cmake in your Wireshark build tree to pick it up.
# The build process mirrors the PacketCircle plugin exactly.

include(WiresharkPlugin)

# Plugin name and version info (major minor micro extra)
set_module_info(packetsanitizer 0 1 2 0)

# Wireshark 5.0 moved the menu / plugin_if API into libuiqt_plugin and added a
# dedicated UI plugin type (installed to plugins/<ver>/ui instead of .../epan).
if(PROJECT_MAJOR_VERSION GREATER_EQUAL 5)
    set(WS_PLUGIN_REGTYPE plugin_ui)
    set(WS_PLUGIN_TYPE    ui)
    set(WS_PLUGIN_EXTRA_LIBS uiqt_plugin)
else()
    set(WS_PLUGIN_REGTYPE plugin)
    set(WS_PLUGIN_TYPE    epan)
    set(WS_PLUGIN_EXTRA_LIBS "")
endif()

# Enable Qt MOC and resource compilation
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

# Qt version selection (inherits from Wireshark build)
# Wireshark 5.0 dropped Qt 5 (and the USE_qt6 option). Use Qt 5 only when an
# older Wireshark tree was explicitly configured with USE_qt6=OFF.
if(DEFINED USE_qt6 AND NOT USE_qt6)
    set(qtver "5")
else()
    set(qtver "6")
endif()

find_package(Qt${qtver} REQUIRED COMPONENTS Core Widgets Gui)

set(PLUGIN_NAME packetsanitizer)

# Source files
set(DISSECTOR_SRC
    packetsanitizer_plugin.c
    sanitizer_engine.c
    ui_bridge.cpp
    ui_main_window.cpp
)

# These files are C++ despite some having .c extensions
set_source_files_properties(
    ui_bridge.cpp
    ui_main_window.cpp
    PROPERTIES LANGUAGE CXX
)

# glibc 2.38 compatibility shim (Linux only)
if(UNIX AND NOT APPLE)
    list(APPEND DISSECTOR_SRC glibc_compat.c)
    set_source_files_properties(glibc_compat.c PROPERTIES
        COMPILE_OPTIONS  "-U_GNU_SOURCE;-D_POSIX_C_SOURCE=200809L"
        LANGUAGE         C
        SKIP_AUTOGEN     ON
    )
endif()

# Qt resource file
set(PLUGIN_RESOURCES
    packetsanitizer.qrc
)

# All plugin files
set(PLUGIN_FILES
    plugin.c
    ${DISSECTOR_SRC}
    ${PLUGIN_RESOURCES}
)

set(PLUGIN_HEADERS
    packetsanitizer_plugin.h
    sanitizer_engine.h
    ui_bridge.h
    ui_main_window.h
)

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# MSVC UTF-8 source encoding
if(MSVC)
    add_compile_options(/utf-8)
endif()

# Disable Qt version tagging (allows loading with any Qt 6.x runtime)
add_definitions(-DQT_NO_VERSION_TAGGING)

set_source_files_properties(
    plugin.c
    PROPERTIES
    SKIP_AUTOGEN ON
    LANGUAGE C
)

set_source_files_properties(
    ${PLUGIN_FILES}
    PROPERTIES
    COMPILE_FLAGS "${WERROR_COMMON_FLAGS}"
)

register_plugin_files(plugin.c
    ${WS_PLUGIN_REGTYPE}
    ${DISSECTOR_SRC}
)

add_wireshark_plugin_library(${PLUGIN_NAME} ${WS_PLUGIN_TYPE})

target_link_libraries(${PLUGIN_NAME}
    epan
    wiretap
    ${WS_PLUGIN_EXTRA_LIBS}
    Qt${qtver}::Core
    Qt${qtver}::Widgets
    Qt${qtver}::Gui
)

install_plugin(${PLUGIN_NAME} ${WS_PLUGIN_TYPE})
