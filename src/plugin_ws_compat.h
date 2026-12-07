/*
 * Wireshark version compatibility shims (4.0 .. 5.x).
 * Include this instead of <epan/plugin_if.h> and <cfile.h>.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef PLUGIN_WS_COMPAT_H
#define PLUGIN_WS_COMPAT_H

#include "ws_version.h"

/* True when building against Wireshark >= maj.min.
 * Do NOT test VERSION_MINOR alone: 5.0 has minor 0, so "VERSION_MINOR >= 6"
 * would wrongly select the pre-4.6 code paths. */
#define PLUGIN_WS_AT_LEAST(maj, min)                                \
    (WIRESHARK_VERSION_MAJOR > (maj) ||                             \
     (WIRESHARK_VERSION_MAJOR == (maj) && WIRESHARK_VERSION_MINOR >= (min)))

/* Wireshark 5.0 moved the plugin interface out of libwireshark into
 * libuiqt_plugin (UI plugin type) and cfile.h into epan/. */
#if PLUGIN_WS_AT_LEAST(5, 0)
#  include <ui/plugins/include/plugin_if.h>
#  include <epan/cfile.h>
#else
#  include <epan/plugin_if.h>
#  include <cfile.h>
#endif

/* Wireshark 5.0 added an "application environment prefix" argument to
 * wtap_open_offline() and the plugin directory functions. Wireshark itself
 * passes application_configuration_environment_prefix(), which is "WIRESHARK"
 * and is not exported to plugins. 5.0 also renamed WTAP_UNCOMPRESSED. */
#if PLUGIN_WS_AT_LEAST(5, 0)
#  define PLUGIN_WS_ENV_PREFIX "WIRESHARK"
#  define plugin_wtap_open_offline(f, t, e, ei, r) \
       wtap_open_offline((f), (t), (e), (ei), (r), PLUGIN_WS_ENV_PREFIX)
#  define plugin_get_plugins_dir()       get_plugins_dir(PLUGIN_WS_ENV_PREFIX)
#  define plugin_get_plugins_pers_dir()  get_plugins_pers_dir(PLUGIN_WS_ENV_PREFIX)
#  define PLUGIN_WTAP_UNCOMPRESSED       WS_FILE_UNCOMPRESSED
#else
#  define plugin_wtap_open_offline(f, t, e, ei, r) \
       wtap_open_offline((f), (t), (e), (ei), (r))
#  define plugin_get_plugins_dir()       get_plugins_dir()
#  define plugin_get_plugins_pers_dir()  get_plugins_pers_dir()
#  define PLUGIN_WTAP_UNCOMPRESSED       WTAP_UNCOMPRESSED
#endif

#endif /* PLUGIN_WS_COMPAT_H */
