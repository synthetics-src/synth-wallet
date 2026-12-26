//! Zebrad EntryPoint

use abscissa_core::{Command, Configurable, FrameworkError, Runnable};
use clap::Parser;
use std::{ffi::OsString, path::PathBuf, sync::LazyLock};

use crate::{application::build_version, config::ZebradConfig};

use super::ZebradCmd;

/// The build version that `--version` and `--help` print.
static BUILD_VERSION: LazyLock<String> = LazyLock::new(|| build_version().to_string());

#[cfg(not(feature = "kallima-public-amounts"))]
const HELP_TEMPLATE: &str = "\
{name} {version}\n
Synth Node (zebrad)\nUpstream Zebra author: {author}\n
The configuration selects the network. The default is Zcash mainnet.\n
{usage-heading} {usage}\n
{all-args}\
";
#[cfg(feature = "kallima-public-amounts")]
const HELP_TEMPLATE: &str = "{name} {version}\nSynth node for the enrolled SYNTH network\n\nGenerate the keyless local configuration with generate, then pass it with -c.\n\n{usage-heading} {usage}\n\n{all-args}";

/// Toplevel entrypoint command.
///
/// Handles obtaining toplevel help as well as verbosity settings.
#[derive(Debug, clap::Parser)]
#[clap(
    version = BUILD_VERSION.as_str(),
    help_template = HELP_TEMPLATE,
    author="Zcash Foundation <zebra@zfnd.org>",

)]
#[cfg_attr(feature = "kallima-public-amounts", clap(name = "zebrad-kallima"))]
pub struct EntryPoint {
    /// Subcommand to execute.
    ///
    /// The `command` option will delegate option parsing to the command type,
    /// starting at the first free argument. Defaults to start.
    #[clap(subcommand)]
    pub cmd: Option<ZebradCmd>,

    /// Path to the configuration file
    #[clap(long, short, help = "path to configuration file")]
    pub config: Option<PathBuf>,

    /// Increase verbosity setting
    #[clap(long, short, help = "be verbose")]
    pub verbose: bool,

    /// Filter strings which override the config file and defaults
    // This can be applied to the default start command if no subcommand is provided.
    #[clap(long, help = "tracing filters which override the zebrad.toml config")]
    filters: Vec<String>,
}

impl EntryPoint {
    /// Borrow the command in the option
    ///
    /// # Panics
    ///
    /// If `cmd` is None
    pub fn cmd(&self) -> &ZebradCmd {
        self.cmd
            .as_ref()
            .expect("should default to start if not provided")
    }

    /// Returns a string that parses to the default subcommand
    pub fn default_cmd_as_str() -> &'static str {
        "start"
    }

    /// Checks if the provided arguments include a subcommand
    fn should_add_default_subcommand(&self) -> bool {
        self.cmd.is_none()
    }

    /// Process command arguments and insert the default subcommand
    /// if no subcommand is provided.
    pub fn process_cli_args(mut args: Vec<OsString>) -> clap::error::Result<Vec<OsString>> {
        let entry_point = EntryPoint::try_parse_from(&args)?;

        // Add the default subcommand to args after the top-level args if cmd is None
        if entry_point.should_add_default_subcommand() {
            args.push(EntryPoint::default_cmd_as_str().into());
            // This duplicates the top-level filters args, but the tracing component only checks `StartCmd.filters`.
            for filter in entry_point.filters {
                args.push(filter.into())
            }
        }

        Ok(args)
    }
}

impl Runnable for EntryPoint {
    fn run(&self) {
        self.cmd().run()
    }
}

impl Command for EntryPoint {
    /// Name of this program as a string
    fn name() -> &'static str {
        ZebradCmd::name()
    }

    /// Description of this program
    fn description() -> &'static str {
        ZebradCmd::description()
    }

    /// Authors of this program
    fn authors() -> &'static str {
        ZebradCmd::authors()
    }
}

impl Configurable<ZebradConfig> for EntryPoint {
    /// Path to the command's configuration file
    fn config_path(&self) -> Option<PathBuf> {
        match &self.config {
            // Use explicit `-c`/`--config` argument if passed
            Some(cfg) => Some(cfg.clone()),

            // Otherwise defer to the toplevel command's config path logic
            None => self.cmd().config_path(),
        }
    }

    /// Process the configuration after it has been loaded, potentially
    /// modifying it or returning an error if options are incompatible
    fn process_config(&self, config: ZebradConfig) -> Result<ZebradConfig, FrameworkError> {
        self.cmd().process_config(config)
    }
}
