//! mqb-flash CLI: VW/Audi ECU flash tool.

mod modules;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;

use mqb_flash_uds::{describe_preconditions, FlashOptions, Interface, ProgressUpdate};
use mqb_modules::FlashInfo;

// ── CLI argument types ────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "mqb-flash", about = "VW/Audi ECU flash tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Decrypt an FRF file (no ZIP extraction)
    DecryptFrf {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = ".")]
        outdir: PathBuf,
    },
    /// Decrypt an FRF file and assemble a full binary image
    ExtractFrf {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        module: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Parse an ODX file and extract flash data blocks
    ExtractOdx {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        module: String,
        #[arg(long, default_value = ".")]
        outdir: PathBuf,
    },
    /// Split a full binary image into named block files
    SplitBin {
        #[arg(long)]
        module: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = ".")]
        outdir: PathBuf,
    },
    /// Combine named block files into a full binary image
    CombineBin {
        #[arg(long)]
        module: String,
        /// Block files in `name:path` format (e.g. `CAL:/path/to/cal.bin`)
        #[arg(long = "block", value_name = "NAME:FILE")]
        blocks: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Fix checksums in a full binary image and write a corrected copy
    Checksum {
        #[arg(long)]
        module: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Patch CBOOT to enable sample mode before fixing checksums
        #[arg(long)]
        patch_cboot: bool,
    },
    /// Flash block files to a connected ECU
    Flash {
        #[arg(long)]
        module: String,
        /// Interface: `socketcan:<ifname>`, `panda`, `j2534[:<dll>][:<bitrate>]`, `j2534-isotp[:<dll>][:<bitrate>]`, or `fake:<fixture.can>`
        #[arg(long)]
        interface: String,
        #[arg(long = "block", value_name = "NAME:FILE")]
        blocks: Vec<String>,
        #[arg(long)]
        patch_cboot: bool,
    },
    /// Unlock ECU sample mode by flashing patch from FRF, ODX, or BIN
    Unlock {
        /// Firmware file (.frf, .odx, or .bin; detected by extension)
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        module: String,
        /// Interface: `socketcan:<ifname>`, `panda`, `j2534[:<dll>][:<bitrate>]`, `j2534-isotp[:<dll>][:<bitrate>]`, or `fake:<fixture.can>`
        #[arg(long)]
        interface: String,
    },
    /// Read ECU data records
    ReadEcu {
        #[arg(long)]
        module: String,
        #[arg(long)]
        interface: String,
    },
    /// Read stored DTCs from the ECU
    ReadDtcs {
        #[arg(long)]
        module: String,
        #[arg(long)]
        interface: String,
    },
}

// ── Main ─────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive("mqb_flash=info".parse()?)
                .from_env_lossy(),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::DecryptFrf { file, outdir } => cmd_decrypt_frf(&file, &outdir),
        Commands::ExtractFrf {
            file,
            module,
            output,
        } => cmd_extract_frf(&file, &module, &output),
        Commands::ExtractOdx {
            file,
            module,
            outdir,
        } => cmd_extract_odx(&file, &module, &outdir),
        Commands::SplitBin {
            module,
            file,
            outdir,
        } => cmd_split_bin(&module, &file, &outdir),
        Commands::CombineBin {
            module,
            blocks,
            output,
        } => cmd_combine_bin(&module, &blocks, &output),
        Commands::Checksum {
            module,
            file,
            output,
            patch_cboot,
        } => cmd_checksum(&module, &file, &output, patch_cboot),
        Commands::Flash {
            module,
            interface,
            blocks,
            patch_cboot,
        } => cmd_flash(&module, &interface, &blocks, patch_cboot).await,
        Commands::Unlock {
            file,
            module,
            interface,
        } => cmd_unlock(&file, &module, &interface).await,
        Commands::ReadEcu { module, interface } => cmd_read_ecu(&module, &interface).await,
        Commands::ReadDtcs { module, interface } => cmd_read_dtcs(&module, &interface).await,
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn get_flash_info(module: &str) -> Result<&'static FlashInfo> {
    modules::get_flash_info(module).ok_or_else(|| {
        let valid = modules::module_names().join(", ");
        anyhow::anyhow!("Unknown module: '{module}'. Valid modules: {valid}")
    })
}

fn parse_block_args(block_args: &[String]) -> Result<HashMap<String, PathBuf>> {
    let mut blocks = HashMap::new();
    for arg in block_args {
        let (name, path_str) = arg
            .split_once(':')
            .with_context(|| format!("Block argument '{arg}' must be in 'NAME:PATH' format"))?;
        blocks.insert(name.to_owned(), PathBuf::from(path_str));
    }
    Ok(blocks)
}

// ── CLI progress display ─────────────────────────────────────────────────────

/// Spawn a task that renders [`ProgressUpdate`] events as indicatif bars.
fn spawn_progress_listener() -> (
    tokio::sync::mpsc::UnboundedSender<ProgressUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ProgressUpdate>();

    let handle = tokio::spawn(async move {
        use indicatif::{MultiProgress, ProgressBar, ProgressStyle};

        let mp = MultiProgress::new();

        // Status line for the current step (spinner).
        let status = mp.add(ProgressBar::new_spinner());
        status.set_style(
            ProgressStyle::with_template("{spinner:.cyan} {msg}")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ "),
        );
        status.enable_steady_tick(std::time::Duration::from_millis(80));

        // Transfer bar, created per block.
        let mut transfer_bar: Option<ProgressBar> = None;

        while let Some(update) = rx.recv().await {
            match &update {
                ProgressUpdate::ClearingDtcs => {
                    status.set_message("Clearing DTCs…");
                }
                ProgressUpdate::DtcsCleared(outcome) => {
                    if !outcome.is_cleared() {
                        status.println(format!("Warning: {outcome}"));
                    }
                }
                ProgressUpdate::Connecting => {
                    status.set_message("Opening extended diagnostic session…");
                }
                ProgressUpdate::ReadVin { vin } => {
                    status.set_message(format!("Connected, VIN {vin}"));
                }
                ProgressUpdate::CheckingPreconditions => {
                    status.set_message("Checking programming preconditions…");
                }
                ProgressUpdate::PreconditionsUnmet(unmet) => {
                    status.println(format!(
                        "Warning: {} unmet programming precondition(s); \
                         programming may be refused:\n{}",
                        unmet.len(),
                        describe_preconditions(unmet)
                    ));
                }
                ProgressUpdate::SwitchPatchUsed => {
                    status.println(
                        "Programming session refused; SwitchPatch fallback accepted \
                         (not an unlock indicator)",
                    );
                }
                ProgressUpdate::ProgrammingSession => {
                    status.set_message("Upgrading to programming session…");
                }
                ProgressUpdate::Authenticating => {
                    status.set_message("Performing SA2 seed-key authentication…");
                }
                ProgressUpdate::WritingWorkshopCode => {
                    status.set_message("Writing workshop code…");
                }
                ProgressUpdate::FlashingBlock { name, index, total } => {
                    // Finish any previous transfer bar.
                    if let Some(bar) = transfer_bar.take() {
                        bar.finish_and_clear();
                        mp.remove(&bar);
                    }
                    status.set_message(format!("Flashing block {name} ({}/{total})…", index + 1));
                }
                ProgressUpdate::BlockErasing { name } => {
                    status.set_message(format!("Erasing {name}…"));
                }
                ProgressUpdate::BlockDownloading { name } => {
                    status.set_message(format!("Requesting download for {name}…"));
                }
                ProgressUpdate::BlockTransferProgress {
                    name,
                    bytes_sent,
                    bytes_total,
                } => {
                    let bar = transfer_bar.get_or_insert_with(|| {
                        let b = mp.add(ProgressBar::new(*bytes_total as u64));
                        b.set_style(
                            ProgressStyle::with_template(
                                "  {bar:40.green/dim} {bytes}/{total_bytes} ({bytes_per_sec}) {msg}"
                            )
                            .unwrap()
                            .progress_chars("━╸─"),
                        );
                        b.set_message(name.clone());
                        b
                    });
                    bar.set_position(*bytes_sent as u64);
                }
                ProgressUpdate::BlockChecksum { name } => {
                    if let Some(bar) = transfer_bar.take() {
                        bar.finish_and_clear();
                        mp.remove(&bar);
                    }
                    status.set_message(format!("Verifying checksum for {name}…"));
                }
                ProgressUpdate::BlockComplete { .. } => {}
                ProgressUpdate::Verifying => {
                    if let Some(bar) = transfer_bar.take() {
                        bar.finish_and_clear();
                        mp.remove(&bar);
                    }
                    status.set_message("Verifying programming dependencies…");
                }
                ProgressUpdate::EcuReset => {
                    status.set_message("Resetting ECU…");
                }
                ProgressUpdate::Complete => {
                    status.finish_with_message("Flash complete");
                    break;
                }
                ProgressUpdate::Error(e) => {
                    if let Some(bar) = transfer_bar.take() {
                        bar.abandon();
                    }
                    status.finish_with_message(format!("Error: {e}"));
                    break;
                }
            }
        }
    });

    (tx, handle)
}

// ── Command implementations ───────────────────────────────────────────────────

fn cmd_decrypt_frf(file: &Path, outdir: &Path) -> Result<()> {
    let encrypted =
        std::fs::read(file).with_context(|| format!("Reading FRF file: {}", file.display()))?;
    let decrypted = mqb_frf::decrypt_frf(&encrypted);

    std::fs::create_dir_all(outdir)?;
    let stem = file.file_stem().unwrap_or_default();
    let out_path = outdir.join(format!("{}.zip", stem.to_string_lossy()));
    std::fs::write(&out_path, &decrypted)?;
    println!("Decrypted FRF written to: {}", out_path.display());
    Ok(())
}

fn cmd_extract_frf(file: &Path, module: &str, output: &Path) -> Result<()> {
    let flash_info = get_flash_info(module)?;
    let data = std::fs::read(file).with_context(|| format!("Reading FRF: {}", file.display()))?;

    let frf_contents = mqb_frf::extract_frf(&data).with_context(|| "Extracting FRF ZIP")?;

    let (_, odx_bytes) = frf_contents
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().ends_with(".odx"))
        .with_context(|| "FRF does not contain an ODX file (SGO format not yet supported)")?;

    let xml = std::str::from_utf8(odx_bytes).with_context(|| "ODX entry is not valid UTF-8")?;
    let (odx_blocks, _boxcodes) =
        mqb_odx::extract_odx(xml, flash_info).with_context(|| "Parsing ODX")?;

    anyhow::ensure!(!odx_blocks.is_empty(), "ODX contains no flash blocks");

    let mut blocks = HashMap::new();
    for (name, bytes) in odx_blocks {
        let block_num = flash_info
            .block_to_number(&name)
            .with_context(|| format!("Unknown ODX block '{name}'"))?;
        println!("{name}: {} bytes", bytes.len());
        blocks.insert(
            name.clone(),
            mqb_modules::BlockData::with_name(block_num, bytes, &name),
        );
    }

    let bin = mqb_binfile::bin_from_blocks(&blocks, flash_info);
    std::fs::write(output, &bin).with_context(|| format!("Writing {}", output.display()))?;
    println!("Written {} bytes to {}", bin.len(), output.display());
    Ok(())
}

fn cmd_extract_odx(file: &Path, module: &str, outdir: &Path) -> Result<()> {
    let flash_info = get_flash_info(module)?;
    let xml = std::fs::read_to_string(file)
        .with_context(|| format!("Reading ODX file: {}", file.display()))?;

    let (data_blocks, allowed_boxcodes) =
        mqb_odx::extract_odx(&xml, flash_info).with_context(|| "Parsing ODX")?;

    println!("Allowed box codes: {}", allowed_boxcodes.join(", "));

    std::fs::create_dir_all(outdir)?;
    for (name, data) in &data_blocks {
        let out_path = outdir.join(format!("{name}.bin"));
        std::fs::write(&out_path, data)?;
        println!("Extracted: {} ({} bytes)", out_path.display(), data.len());
    }
    Ok(())
}

fn cmd_split_bin(module: &str, file: &Path, outdir: &Path) -> Result<()> {
    let flash_info = get_flash_info(module)?;
    let blocks =
        mqb_binfile::blocks_from_file(file, flash_info).with_context(|| "Splitting binary")?;

    std::fs::create_dir_all(outdir)?;
    for (name, block) in &blocks {
        let out_path = outdir.join(format!("{name}.bin"));
        std::fs::write(&out_path, &block.block_bytes)?;
        println!(
            "Block {}: {} ({} bytes)",
            block.block_number,
            out_path.display(),
            block.block_bytes.len()
        );
    }
    Ok(())
}

fn cmd_combine_bin(module: &str, block_args: &[String], output: &Path) -> Result<()> {
    let flash_info = get_flash_info(module)?;
    let block_files = parse_block_args(block_args)?;

    let mut blocks = HashMap::new();
    for (name, path) in &block_files {
        let data = std::fs::read(path)
            .with_context(|| format!("Reading block file: {}", path.display()))?;
        let block_num = flash_info
            .block_to_number(name)
            .with_context(|| format!("Unknown block name: '{name}' for module '{module}'"))?;
        blocks.insert(
            name.clone(),
            mqb_modules::BlockData::with_name(block_num, data, name),
        );
    }

    let bin = mqb_binfile::bin_from_blocks(&blocks, flash_info);
    std::fs::write(output, &bin)?;
    println!("Written {} bytes to {}", bin.len(), output.display());
    Ok(())
}

fn cmd_checksum(module: &str, file: &Path, output: &Path, patch_cboot: bool) -> Result<()> {
    use mqb_checksum::{validate_dq381, validate_dsg, validate_haldex};
    use mqb_modules::{ChecksumKind, ChecksumState};

    let flash_info = get_flash_info(module)?;

    let mut data =
        std::fs::read(file).with_context(|| format!("Reading binary: {}", file.display()))?;

    if patch_cboot {
        let block_num = flash_info
            .block_to_number("CBOOT")
            .ok_or_else(|| anyhow::anyhow!("Module '{module}' has no CBOOT block"))?;
        let offset = flash_info
            .binfile_offset(block_num)
            .ok_or_else(|| anyhow::anyhow!("No binfile offset for CBOOT block"))?;
        let length = flash_info
            .block_length(block_num)
            .ok_or_else(|| anyhow::anyhow!("No block length for CBOOT block"))?;
        let end = offset + length;
        anyhow::ensure!(end <= data.len(), "CBOOT block extends beyond binary");
        let patched =
            mqb_cboot::patch_cboot(&data[offset..end]).with_context(|| "CBOOT patch failed")?;
        data[offset..end].copy_from_slice(&patched);
        println!("CBOOT: sample mode patch applied");
    }

    let blocks = mqb_binfile::blocks_from_bytes(&data, flash_info);
    let mut any_failed = false;

    for (name, block) in &blocks {
        let block_num = block.block_number;

        // Skip blocks with an external checksum: DQ250's DRIVER block is
        // 0x80E bytes of code, and writing a JAMCRC over its tail corrupts it.
        if !flash_info.has_internal_checksum(block_num) {
            println!("{name}: skipped (checksum supplied externally)");
            continue;
        }

        let (state, fixed) = match flash_info.checksum_kind {
            ChecksumKind::Dq381 => {
                let base = mqb_modules::modules::dq381::BLOCK_BASE_ADDRESSES
                    .iter()
                    .find(|(n, _)| *n == block_num)
                    .map(|(_, a)| *a)
                    .unwrap_or(0);
                validate_dq381(&block.block_bytes, base, true)
            }
            ChecksumKind::Dsg => validate_dsg(&block.block_bytes, true),
            ChecksumKind::Haldex => {
                validate_haldex(&block.block_bytes, block_num, flash_info, true)
            }
            ChecksumKind::Simos => {
                mqb_checksum::validate_simos_block(flash_info, &block.block_bytes, block_num, true)
            }
        };

        match state {
            ChecksumState::Valid => println!("{name}: valid"),
            ChecksumState::Fixed => {
                println!("{name}: fixed");
                if let Some(offset) = flash_info.binfile_offset(block_num) {
                    let len = fixed.len().min(data.len().saturating_sub(offset));
                    data[offset..offset + len].copy_from_slice(&fixed[..len]);
                }
            }
            ChecksumState::Invalid => {
                any_failed = true;
                println!("{name}: invalid (could not fix)");
            }
            ChecksumState::Failed => {
                any_failed = true;
                println!("{name}: failed");
            }
        }
    }

    if any_failed {
        bail!("One or more blocks could not be checksummed");
    }

    std::fs::write(output, &data)?;
    println!("Written {} bytes to {}", data.len(), output.display());
    Ok(())
}

async fn cmd_flash(
    module: &str,
    interface_str: &str,
    block_args: &[String],
    patch_cboot: bool,
) -> Result<()> {
    use mqb_modules::PreparedBlockData;

    let flash_info = get_flash_info(module)?;
    let interface: Interface = interface_str.parse().map_err(anyhow::Error::msg)?;
    let block_files = parse_block_args(block_args)?;

    // Load every block first: the checksum pass runs before compression and
    // ECM3 over CAL may need ASW1.
    let mut raw: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut names: HashMap<u8, String> = HashMap::new();
    for (name, path) in &block_files {
        let data =
            std::fs::read(path).with_context(|| format!("Reading block: {}", path.display()))?;
        let block_num = flash_info
            .block_to_number(name)
            .with_context(|| format!("Unknown block: '{name}'"))?;
        raw.insert(block_num, data);
        names.insert(block_num, name.clone());
    }

    // Fix internal checksums (and patch CBOOT if asked); a stale checksum is
    // rejected by the ECU after the full transfer.
    let report = mqb_flash_uds::checksum_and_patch_blocks(flash_info, &mut raw, patch_cboot)
        .with_context(|| "Correcting checksums")?;
    for note in &report.notes {
        println!("{note}");
    }

    let mut blocks: Vec<PreparedBlockData> = Vec::new();
    for (&block_num, data) in &raw {
        let mut prepared = if block_num <= 5 {
            mqb_flash_uds::prepare_block(flash_info, block_num, data)
        } else {
            mqb_flash_uds::prepare_patch_block(flash_info, block_num, data)
        };
        // Keep the caller's block name for the log.
        if let Some(n) = names.get(&block_num) {
            prepared.block_name = n.clone();
        }
        blocks.push(prepared);
    }

    // Flash in block-number order.
    blocks.sort_by_key(|b| b.block_number);

    let (progress_tx, progress_handle) = spawn_progress_listener();

    let opts = FlashOptions {
        interface,
        patch_cboot,
        stmin_override: None,
        workshop_code: [0x20, 0x04, 0x20, 0x42, 0x04, 0x20, 0x42, 0xB1, 0x3D],
        progress_tx: Some(progress_tx.clone()),
    };

    let result = mqb_flash_uds::flash_blocks(flash_info, blocks, opts).await;
    match &result {
        Ok(()) => {
            let _ = progress_tx.send(ProgressUpdate::Complete);
        }
        Err(e) => {
            let _ = progress_tx.send(ProgressUpdate::Error(e.to_string()));
        }
    }
    let _ = progress_handle.await;
    result.with_context(|| "Flash failed")?;

    Ok(())
}

async fn cmd_unlock(firmware_path: &Path, module: &str, interface_str: &str) -> Result<()> {
    use mqb_modules::PreparedBlockData;

    let flash_info = get_flash_info(module)?;
    let interface: Interface = interface_str.parse().map_err(anyhow::Error::msg)?;

    let patch_info = flash_info.patch_info.as_ref().ok_or_else(|| {
        anyhow::anyhow!("Module '{module}' does not support unlock (no patch_info)")
    })?;

    // File type is detected by extension.
    let raw_blocks = mqb_binfile::load_raw_blocks(firmware_path, flash_info)?;

    // Validate the box code in CAL (block 5).
    let cal_bytes = raw_blocks
        .get(&5)
        .ok_or_else(|| anyhow::anyhow!("FRF does not contain CAL (block 5)"))?;

    let (box_start, box_end) = flash_info
        .box_code_location(5)
        .ok_or_else(|| anyhow::anyhow!("No box_code_location for block 5"))?;
    anyhow::ensure!(
        box_end <= cal_bytes.len(),
        "Box code range out of bounds in CAL block"
    );

    let file_box_code = std::str::from_utf8(&cal_bytes[box_start..box_end])
        .with_context(|| "Box code bytes are not valid UTF-8")?
        .trim();

    let expected_prefix = patch_info.patch_box_code.split('_').next().unwrap_or("");
    if file_box_code != expected_prefix {
        bail!(
            "Box code mismatch: file has '{file_box_code}' but unlock patch requires '{expected_prefix}' \
             (full patch_box_code: '{}')",
            patch_info.patch_box_code
        );
    }
    println!("Box code validated: {file_box_code}");

    // Unlock order: 1, 2, 3, 4, patch (pbi+5), 5.
    let patch_block_num = patch_info.patch_block_index + 5;
    let normal_order: &[u8] = &[1, 2, 3, 4];

    let mut blocks: Vec<PreparedBlockData> = Vec::new();

    for &block_num in normal_order {
        let raw = raw_blocks
            .get(&block_num)
            .ok_or_else(|| anyhow::anyhow!("FRF is missing block {block_num}"))?;
        let prepared = mqb_flash_uds::prepare_block(flash_info, block_num, raw);
        println!(
            "Prepared block {block_num} ({}): {} bytes compressed+encrypted",
            prepared.block_name,
            prepared.block_encrypted_bytes.len()
        );
        blocks.push(prepared);
    }

    let patch =
        mqb_flash_uds::prepare_patch_block(flash_info, patch_block_num, patch_info.patch_bytes);
    println!(
        "Prepared patch block {patch_block_num}: {} bytes encrypted",
        patch.block_encrypted_bytes.len()
    );
    blocks.push(patch);

    let mut cal = mqb_flash_uds::prepare_block(flash_info, 5, cal_bytes);
    cal.boxcode = file_box_code.to_owned();
    println!(
        "Prepared block 5 (CAL): {} bytes compressed+encrypted",
        cal.block_encrypted_bytes.len()
    );
    blocks.push(cal);

    let (progress_tx, progress_handle) = spawn_progress_listener();

    let opts = FlashOptions {
        interface,
        patch_cboot: false,
        stmin_override: None,
        workshop_code: [0x20, 0x04, 0x20, 0x42, 0x04, 0x20, 0x42, 0xB1, 0x3D],
        progress_tx: Some(progress_tx.clone()),
    };

    let result = mqb_flash_uds::flash_blocks(flash_info, blocks, opts).await;
    match &result {
        Ok(()) => {
            let _ = progress_tx.send(ProgressUpdate::Complete);
        }
        Err(e) => {
            let _ = progress_tx.send(ProgressUpdate::Error(e.to_string()));
        }
    }
    let _ = progress_handle.await;
    result.with_context(|| "Unlock flash failed")?;

    Ok(())
}

async fn cmd_read_ecu(module: &str, interface_str: &str) -> Result<()> {
    let flash_info = get_flash_info(module)?;
    let interface: Interface = interface_str.parse().map_err(anyhow::Error::msg)?;

    let data = mqb_flash_uds::read_ecu_data(flash_info, interface)
        .await
        .with_context(|| "Reading ECU data")?;

    for (key, value) in &data {
        println!("{key}: {value}");
    }
    Ok(())
}

async fn cmd_read_dtcs(module: &str, interface_str: &str) -> Result<()> {
    let _flash_info = get_flash_info(module)?;
    let _interface: Interface = interface_str.parse().map_err(anyhow::Error::msg)?;
    println!("read-dtcs: not yet implemented");
    Ok(())
}
