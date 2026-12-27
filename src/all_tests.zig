// src/all_tests.zig
const build_options = @import("build_options");

test {
    _ = @import("./impl/fw4_policy.zig");
    if (build_options.rathole_client_mode or build_options.rathole_server_mode) {
        _ = @import("./impl/rathole_forward.zig");
    }
    _ = @import("./impl/frp_status.zig");
    _ = @import("./config/mod.zig");
    _ = @import("./config/helper.zig");
    if (build_options.uci_mode) _ = @import("./config/uci_loader.zig");
    _ = @import("./config/json_loader.zig");
    _ = @import("./config/provider.zig");
    _ = @import("./config/types.zig");
    _ = @import("./app_forward_test.zig");
    _ = @import("./event_log.zig");
    _ = @import("./file_log.zig");
    _ = @import("./loader/dynamic_lib.zig");
    _ = @import("./process_lock_test.zig");
    _ = @import("./signal_compat.zig");
    _ = @import("./uci/mod.zig");
    _ = @import("./impl/project_status.zig");
    _ = @import("./impl/frp_common.zig");
    _ = @import("./impl/frp_config_file.zig");
    _ = @import("./impl/frps_forward.zig");
    _ = @import("./impl/app_forward/common.zig");
    _ = @import("./reload.zig");
    _ = @import("./reload_operations.zig");
    _ = @import("./runtime_controller.zig");
    _ = @import("./external_config_test.zig");
    _ = @import("./impl/wol.zig");
    _ = @import("./impl/protocol_detector.zig");
    _ = @import("./impl/first_packet_hook.zig");

    if (build_options.ddns_mode) {
        _ = @import("./impl/ddns_manager.zig");
        _ = @import("./impl/ddns/libddns.zig");
    }

    if (build_options.frpc_mode) {
        _ = @import("./impl/frpc_forward.zig");
    }

    if (build_options.frps_mode) {
        _ = @import("./impl/frps/libfrps.zig");
    }

    if (build_options.ubus_mode) {
        _ = @import("./ubus/server.zig");
        _ = @import("./ubus/serialization.zig");
    }
}
