//! Zed extension for nftables.
//!
//! All language intelligence lives in the editor-agnostic `nft-language-server`
//! (packages/language-server). This extension only locates or installs the
//! server and starts it. The server is looked up in this order:
//!
//! 1. `lsp.nft-language-server.binary.path` from Zed settings,
//! 2. `nft-language-server` on the worktree's `PATH`,
//! 3. the `nft-language-server` npm package, installed and run with Zed's Node.

use std::{env, fs};
use zed_extension_api::{
    self as zed, serde_json, settings::LspSettings, LanguageServerId, LanguageServerInstallationStatus, Result,
};

const SERVER_ID: &str = "nft-language-server";
const NPM_PACKAGE: &str = "nft-language-server";
const BINARY_NAME: &str = "nft-language-server";
const SERVER_SCRIPT: &str = "node_modules/nft-language-server/dist/server.cjs";

struct NftablesExtension {
    did_find_server: bool,
}

impl NftablesExtension {
    fn server_script_exists() -> bool {
        fs::metadata(SERVER_SCRIPT).map_or(false, |m| m.is_file())
    }

    /// Installs (or updates) the npm package and returns the path to the server script.
    fn npm_server_script(&mut self, id: &LanguageServerId) -> Result<String> {
        let exists = Self::server_script_exists();
        if self.did_find_server && exists {
            return Ok(SERVER_SCRIPT.to_string());
        }

        zed::set_language_server_installation_status(id, &LanguageServerInstallationStatus::CheckingForUpdate);
        let latest = match zed::npm_package_latest_version(NPM_PACKAGE) {
            Ok(version) => version,
            Err(err) if exists => {
                // Offline: keep using the installed version.
                eprintln!("nftables: could not check for updates: {err}");
                self.did_find_server = true;
                return Ok(SERVER_SCRIPT.to_string());
            }
            Err(err) => {
                return Err(format!(
                    "could not find the '{NPM_PACKAGE}' npm package ({err}). Install it globally \
                     (`npm i -g {NPM_PACKAGE}`) or set `lsp.{SERVER_ID}.binary.path` in your settings."
                ))
            }
        };

        let installed = zed::npm_package_installed_version(NPM_PACKAGE)?;
        if !exists || installed.as_deref() != Some(latest.as_str()) {
            zed::set_language_server_installation_status(id, &LanguageServerInstallationStatus::Downloading);
            match zed::npm_install_package(NPM_PACKAGE, &latest) {
                Ok(()) if Self::server_script_exists() => {}
                Ok(()) => return Err(format!("installed '{NPM_PACKAGE}' but '{SERVER_SCRIPT}' is missing")),
                Err(err) if exists => eprintln!("nftables: failed to update '{NPM_PACKAGE}': {err}"),
                Err(err) => return Err(err),
            }
        }

        zed::set_language_server_installation_status(id, &LanguageServerInstallationStatus::None);
        self.did_find_server = true;
        Ok(SERVER_SCRIPT.to_string())
    }
}

impl zed::Extension for NftablesExtension {
    fn new() -> Self {
        Self { did_find_server: false }
    }

    fn language_server_command(&mut self, id: &LanguageServerId, worktree: &zed::Worktree) -> Result<zed::Command> {
        let binary = LspSettings::for_worktree(SERVER_ID, worktree)
            .ok()
            .and_then(|settings| settings.binary);
        let user_args = binary.as_ref().and_then(|b| b.arguments.clone());
        let user_env: Vec<(String, String)> = binary
            .as_ref()
            .and_then(|b| b.env.clone())
            .map(|env| env.into_iter().collect())
            .unwrap_or_default();

        // 1. Explicit path from settings.
        if let Some(path) = binary.as_ref().and_then(|b| b.path.clone()) {
            return Ok(zed::Command {
                command: path,
                args: user_args.unwrap_or_else(|| vec!["--stdio".into()]),
                env: user_env,
            });
        }

        // 2. Server on PATH (e.g. `npm i -g nft-language-server` or `npm link`).
        if let Some(path) = worktree.which(BINARY_NAME) {
            let mut env = worktree.shell_env();
            env.extend(user_env);
            return Ok(zed::Command {
                command: path,
                args: user_args.unwrap_or_else(|| vec!["--stdio".into()]),
                env,
            });
        }

        // 3. npm package run with Zed's bundled Node.js.
        let script = self.npm_server_script(id)?;
        let script = env::current_dir()
            .map_err(|e| e.to_string())?
            .join(script)
            .to_string_lossy()
            .to_string();
        let mut args = vec![script, "--stdio".to_string()];
        if let Some(extra) = user_args {
            args.extend(extra.into_iter().filter(|a| a != "--stdio"));
        }
        Ok(zed::Command {
            command: zed::node_binary_path()?,
            args,
            env: user_env,
        })
    }

    fn language_server_initialization_options(
        &mut self,
        _id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<Option<serde_json::Value>> {
        Ok(LspSettings::for_worktree(SERVER_ID, worktree)
            .ok()
            .and_then(|settings| settings.initialization_options))
    }

    fn language_server_workspace_configuration(
        &mut self,
        _id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<Option<serde_json::Value>> {
        let settings = LspSettings::for_worktree(SERVER_ID, worktree)
            .ok()
            .and_then(|settings| settings.settings)
            .unwrap_or_else(|| serde_json::json!({}));
        // The server requests the `nft` section.
        Ok(Some(serde_json::json!({ "nft": settings })))
    }
}

zed::register_extension!(NftablesExtension);
