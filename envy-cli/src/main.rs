use clap::{Parser, Subcommand};
use colored::Colorize;
use dirs::home_dir;
use envy_core::{Vault, set_key, get_key, list_keys, EnvyError};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "envy", about = "Encrypted environment variable manager")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Link current directory to a profile
    Init { name: Option<String> },
    /// Set a variable: KEY=value
    Set { pair: String },
    /// Get a variable value
    Get { key: String },
    /// List all variables
    List {
        #[arg(long)]
        reveal: bool,
    },
    /// Remove a variable
    Remove { key: String },
    /// Run a command with secrets injected
    Run { cmd: Vec<String> },
    /// Export variables as .env format
    Export,
    /// Compare two profiles
    Diff { profile_a: String, profile_b: String },
    /// List all profiles in the vault
    Profiles,
    /// Delete a profile
    Delete { profile: String },
}

fn vault_path() -> PathBuf {
    home_dir().expect("cannot find home dir").join(".envy").join("vault.rdb")
}

fn read_link() -> Option<(String, String)> {
    let content = std::fs::read_to_string(".envy").ok()?;
    let mut profile = None;
    let mut project = None;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("profile=") { profile = Some(v.to_string()); }
        if let Some(v) = line.strip_prefix("project=") { project = Some(v.to_string()); }
    }
    Some((profile?, project?))
}

fn prompt_password(label: &str) -> String {
    rpassword::prompt_password(format!("{} ", label)).unwrap_or_default()
}

fn print_error(e: &EnvyError) {
    eprintln!("{} {}", "error:".red().bold(), e);
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        print_error(&e);
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), EnvyError> {
    match cli.command {
        Commands::Init { name } => cmd_init(name),
        Commands::Set { pair } => cmd_set(pair),
        Commands::Get { key } => cmd_get(key),
        Commands::List { reveal } => cmd_list(reveal),
        Commands::Remove { key } => cmd_remove(key),
        Commands::Run { cmd } => cmd_run(cmd),
        Commands::Export => cmd_export(),
        Commands::Diff { profile_a, profile_b } => cmd_diff(profile_a, profile_b),
        Commands::Profiles => cmd_profiles(),
        Commands::Delete { profile } => cmd_delete(profile),
    }
}

fn cmd_init(name: Option<String>) -> Result<(), EnvyError> {
    let profile = name.unwrap_or_else(|| "default".to_string());
    let project = std::env::current_dir()
        .map(|p| p.file_name().and_then(|n| n.to_str()).unwrap_or("project").to_string())
        .unwrap_or_else(|_| "project".to_string());

    let content = format!("profile={}\nproject={}\n", profile, project);
    std::fs::write(".envy", content).map_err(EnvyError::from)?;
    println!("{} linked to profile {} (project: {})", "✓".green(), profile.cyan(), project.cyan());
    Ok(())
}

fn cmd_set(pair: String) -> Result<(), EnvyError> {
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let (key, value) = pair.split_once('=').ok_or_else(|| EnvyError::IoError("use KEY=value format".into()))?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vpath = vault_path();
    let mut vault = Vault::load(&vpath)?;
    set_key(&mut vault, &project, &profile, key, value, &password)?;
    vault.save(&vpath)?;
    println!("{} {} set", "✓".green(), key.cyan());
    Ok(())
}

fn cmd_get(key: String) -> Result<(), EnvyError> {
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vault = Vault::load(&vault_path())?;
    let value = get_key(&vault, &project, &profile, &key, &password)?;
    println!("{}", value);
    Ok(())
}

fn cmd_list(reveal: bool) -> Result<(), EnvyError> {
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vault = Vault::load(&vault_path())?;
    let vars = list_keys(&vault, &project, &profile, &password)?;
    if vars.is_empty() {
        println!("{}", "no variables set".dimmed());
        return Ok(());
    }
    let mut keys: Vec<_> = vars.keys().collect();
    keys.sort();
    for key in keys {
        let val = if reveal { vars[key].clone() } else { "••••••••".dimmed().to_string() };
        println!("{} = {}", key.cyan(), val);
    }
    Ok(())
}

fn cmd_remove(key: String) -> Result<(), EnvyError> {
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vpath = vault_path();
    let mut vault = Vault::load(&vpath)?;
    envy_core::remove_key(&mut vault, &project, &profile, &key, &password)?;
    vault.save(&vpath)?;
    println!("{} {} removed", "✓".green(), key.cyan());
    Ok(())
}

fn cmd_run(cmd: Vec<String>) -> Result<(), EnvyError> {
    if cmd.is_empty() {
        return Err(EnvyError::IoError("no command provided".into()));
    }
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vault = Vault::load(&vault_path())?;
    let vars = list_keys(&vault, &project, &profile, &password)?;

    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .envs(&vars)
        .status()
        .map_err(|e| EnvyError::IoError(e.to_string()))?;

    std::process::exit(status.code().unwrap_or(1));
}

fn cmd_export() -> Result<(), EnvyError> {
    let (profile, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let password = prompt_password(&format!("Password for [{}]:", profile));
    let vault = Vault::load(&vault_path())?;
    let vars = list_keys(&vault, &project, &profile, &password)?;
    let mut keys: Vec<_> = vars.keys().collect();
    keys.sort();
    for key in keys {
        println!("{}={}", key, vars[key]);
    }
    Ok(())
}

fn cmd_diff(name_a: String, name_b: String) -> Result<(), EnvyError> {
    let (_, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let pw_a = prompt_password(&format!("Password for [{}]:", name_a));
    let pw_b = prompt_password(&format!("Password for [{}]:", name_b));
    let vault = Vault::load(&vault_path())?;
    let diff = envy_core::diff_profiles(&vault, &project, &name_a, &pw_a, &name_b, &pw_b)?;
    if diff.is_empty() {
        println!("{}", "profiles are identical".dimmed());
        return Ok(());
    }
    for entry in &diff {
        match entry {
            envy_core::DiffEntry::Added(k, v)       => println!("{} {}={}", "+".green(),  k.green(),  v),
            envy_core::DiffEntry::Removed(k, v)     => println!("{} {}={}", "-".red(),    k.red(),    v),
            envy_core::DiffEntry::Changed(k, a, b)  => println!("{} {} {} → {}", "~".yellow(), k.yellow(), a.dimmed(), b),
        }
    }
    Ok(())
}

fn cmd_profiles() -> Result<(), EnvyError> {
    let vault = Vault::load(&vault_path())?;
    if vault.profiles.is_empty() {
        println!("{}", "no profiles".dimmed());
        return Ok(());
    }
    for p in &vault.profiles {
        println!("{} {}", p.project.dimmed(), p.name.cyan());
    }
    Ok(())
}

fn cmd_delete(profile: String) -> Result<(), EnvyError> {
    let (_, project) = read_link().ok_or(EnvyError::VaultNotFound)?;
    let vpath = vault_path();
    let mut vault = Vault::load(&vpath)?;
    let deleted = vault.delete_profile(&project, &profile);
    if !deleted {
        return Err(EnvyError::ProfileNotFound(profile));
    }
    vault.save(&vpath)?;
    println!("{} profile {} deleted", "✓".green(), profile.cyan());
    Ok(())
}
