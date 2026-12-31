use anyhow::{Context, Result};
use clap::Parser;

use crate::actions;
use crate::application::Application;
use crate::cli::{
    Cli, Command, DebugCommand, HotspotCommand, NetworkCommand, VpnCommand, WifiCommand,
};
use crate::logging;
use crate::nm::Nm;
use crate::protocol::Method;

pub async fn run() -> Result<()> {
    crate::error::operation_result(crate::error::ErrorOperation::Initialize, run_inner().await)
}

async fn run_inner() -> Result<()> {
    let Cli {
        verbose,
        log_file,
        direct,
        command,
    } = Cli::parse();
    let _log_guard = logging::init(verbose, log_file, matches!(command, Command::Daemon))?;

    match command {
        Command::Client => return crate::client::run().await,
        Command::Daemon => return crate::daemon::run_daemon().await,
        _ => {}
    }

    run_blocking(move || {
        if try_forward(&command, direct)? {
            return Ok(());
        }
        run_command(command)
    })
    .await
}

async fn run_blocking<T>(task: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .context("join blocking command task")?
}

fn try_forward(command: &Command, direct: bool) -> Result<bool> {
    if direct || std::env::var_os("NM_DAEMON_DIRECT").is_some() {
        return Ok(false);
    }
    // This runs on the blocking command thread: stdin is read and stdout
    // written synchronously while the session connection runs on the runtime.
    let forwarded = tokio::runtime::Handle::current()
        .block_on(crate::daemon_forward::try_forward_command(command));
    match forwarded? {
        crate::daemon_forward::ForwardOutcome::Handled => Ok(true),
        crate::daemon_forward::ForwardOutcome::DirectConnect(request) => {
            with_nm(|nm| actions::print_connect_attempt(nm, *request))?;
            Ok(true)
        }
        crate::daemon_forward::ForwardOutcome::NotForwardable
        | crate::daemon_forward::ForwardOutcome::Unavailable => Ok(false),
    }
}

fn run_command(command: Command) -> Result<()> {
    match command {
        Command::Daemon | Command::Client => {
            unreachable!("daemon and client commands are dispatched asynchronously")
        }
        Command::Wifi { command } => run_wifi_command(command),
        Command::Network { command } => run_network_command(command),
        Command::Hotspot { command } => run_hotspot_command(command),
        Command::Vpn { command } => run_vpn_command(command),
        Command::Debug { command } => run_debug_command(command),
    }
}

fn run_network_command(command: NetworkCommand) -> Result<()> {
    match command {
        NetworkCommand::Connectivity => with_nm(actions::print_connectivity_state),
        NetworkCommand::Status => print_query(Method::NetworkState, |app| app.network_state()),
        NetworkCommand::Devices => print_query(Method::NetworkDevices, |app| app.network_devices()),
        NetworkCommand::Connections => {
            print_query(Method::NetworkConnections, |app| app.network_connections())
        }
        NetworkCommand::Inventory => {
            print_query(Method::NetworkInventory, |app| app.network_inventory())
        }
        NetworkCommand::Activate(options) => {
            with_nm(|nm| actions::activate_network_profile(nm, &options))
        }
        NetworkCommand::Deactivate(options) => {
            with_nm(|nm| actions::deactivate_network_connection(nm, &options))
        }
    }
}

fn run_vpn_command(command: VpnCommand) -> Result<()> {
    match command {
        VpnCommand::List => print_query(Method::VpnList, |app| app.vpn_profiles()),
        VpnCommand::Status => print_query(Method::VpnStatus, |app| app.vpn_status()),
        VpnCommand::Connect(options) => with_nm(|nm| actions::connect_vpn(nm, &options)),
        VpnCommand::Disconnect(options) => with_nm(|nm| actions::disconnect_vpn(nm, &options)),
    }
}

fn run_hotspot_command(command: HotspotCommand) -> Result<()> {
    match command {
        HotspotCommand::Capabilities => print_query(Method::HotspotCapabilities, |app| {
            app.hotspot_capabilities()
        }),
        HotspotCommand::Status => print_query(Method::HotspotStatus, |app| app.hotspot_status()),
        HotspotCommand::Start(options) => with_nm(|nm| actions::start_hotspot(nm, &options)),
        HotspotCommand::Stop => print_query(Method::HotspotStop, |app| app.stop_hotspot()),
    }
}

fn run_wifi_command(command: WifiCommand) -> Result<()> {
    match command {
        WifiCommand::Networks(options) => with_nm(|nm| actions::print_networks(nm, options)),
        WifiCommand::Scan(options) => with_nm(|nm| actions::run_scan(nm, options)),
        WifiCommand::Connect(options) => with_nm(|nm| actions::connect_ssid(nm, options)),
        WifiCommand::ConnectTarget(options) => with_nm(|nm| actions::connect_target(nm, options)),
        WifiCommand::Saved => with_nm(actions::print_saved_profiles),
        WifiCommand::Profile { command } => with_nm(|nm| actions::run_profile_command(nm, command)),
        WifiCommand::Status => with_nm(actions::print_status),
        WifiCommand::Disconnect => with_nm(actions::disconnect),
    }
}

fn run_debug_command(command: DebugCommand) -> Result<()> {
    match command {
        DebugCommand::Logs(options) => crate::log_store::print(&options),
        DebugCommand::Diagnose { json } => with_nm(|nm| crate::diagnose::print_diagnosis(nm, json)),
        DebugCommand::ContractFixture => crate::contract::print_shelllist_contract_fixture(),
        DebugCommand::ContractFixtures => crate::contract::print_method_contract_fixtures(),
        DebugCommand::ProtocolRegistry => crate::output::print_api_data(
            "protocol",
            &crate::protocol::contract_registry(),
            "serialize protocol registry",
        ),
    }
}

pub fn report_error(err: &anyhow::Error) {
    if crate::output::is_reported_error(err) {
        return;
    }

    let report = crate::error::ErrorReport::from_error(err, crate::error::ErrorOperation::Unknown);
    if let Err(report_err) = crate::output::print_error_report(&report) {
        eprintln!("Error: {err:#}");
        eprintln!("Also failed to serialize API error response: {report_err:#}");
    }
}

fn print_query<T: serde::Serialize>(
    method: Method,
    query: impl FnOnce(&Application<'_>) -> Result<T>,
) -> Result<()> {
    with_nm(|nm| actions::print_query(nm, method, query))
}

fn with_nm<T>(f: impl FnOnce(&Nm) -> Result<T>) -> Result<T> {
    let nm = Nm::new()?.scoped()?;
    let result = f(&nm)?;
    nm.ensure_current_owner()?;
    Ok(result)
}
