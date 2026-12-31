use anyhow::{Context, Result};
use frida::{Frida, Message, Script, Session};
use serde_json::{Value, json};
use std::env::{current_dir, home_dir};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

mod flac_tail;

static FRIDA: LazyLock<Frida> = LazyLock::new(|| unsafe { Frida::obtain() });

const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
const FILE_TIMEOUT: Duration = Duration::from_secs(600);
const DLL_WAIT: Duration = Duration::from_secs(30);
const INIT_RETRY_INTERVAL: Duration = Duration::from_secs(1);

enum Event {
    Ready,
    Starting(String),
    Finished {
        ok: usize,
        failed: usize,
        skipped: usize,
    },
    Fatal(String),
}

fn main() -> Result<()> {
    let (tx, rx) = mpsc::channel();
    // frida 的 Script/Exports 含 Rc（!Send），只能在单个线程里创建和使用，
    // 所以把全部 frida 调用放进 worker，主线程只做超时看门狗。
    std::thread::spawn(move || {
        if let Err(err) = worker(&tx) {
            let _ = tx.send(Event::Fatal(format!("{err:#}")));
        }
    });

    let mut current = String::from("附加 QQ 音乐");
    let mut limit = Some(STARTUP_TIMEOUT);
    loop {
        let received = match limit {
            Some(timeout) => rx.recv_timeout(timeout),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match received {
            Ok(Event::Ready) => limit = None,
            Ok(Event::Starting(name)) => {
                println!("[*] 处理文件: {name}");
                current = name;
                limit = Some(FILE_TIMEOUT);
            }
            Ok(Event::Finished {
                ok,
                failed,
                skipped,
            }) => {
                println!("[*] 汇总：成功 {ok} / 失败 {failed} / 跳过 {skipped}");
                pause();
                return Ok(());
            }
            Ok(Event::Fatal(message)) => {
                eprintln!("[!] {message}");
                pause();
                std::process::exit(1);
            }
            Err(RecvTimeoutError::Timeout) => {
                eprintln!(
                    "[!] {current} 超时（{} 秒），放弃并退出",
                    limit.map_or(0, |timeout| timeout.as_secs())
                );
                pause();
                std::process::exit(2);
            }
            Err(RecvTimeoutError::Disconnected) => {
                eprintln!("[!] 工作线程异常退出");
                pause();
                std::process::exit(1);
            }
        }
    }
}

// 双击运行时窗口在退出后立即关闭，等回车让人看清结果；stdin 为管道/重定向时 read_line 立即返回，不阻塞脚本。
fn pause() {
    println!("\n按回车键退出…");
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn worker(tx: &Sender<Event>) -> Result<()> {
    // frida 0.16 的 Session/Script 带 phantom 生命周期，create_script 按 Session 的生命周期借用，
    // 无法把 (Session, Script) 放进同一个容器；泄漏到进程结束（看门狗退出时一并回收）。
    let device_manager: &'static frida::DeviceManager<'static> =
        Box::leak(Box::new(frida::DeviceManager::obtain(&FRIDA)));
    let device: &'static frida::Device<'static> =
        Box::leak(Box::new(device_manager.get_local_device()?));
    println!("[*] Frida version: {}", Frida::version());
    println!("[*] Device name: {}", device.get_name());

    // 只认 QQMusic.exe 本身：上游用 contains("qqmusic")，会选中 qqmusic_des.exe 自己或残留实例。
    let candidates: Vec<(u32, String)> = device
        .enumerate_processes()
        .into_iter()
        .filter(|process| process.get_name().eq_ignore_ascii_case("qqmusic.exe"))
        .filter(|process| process.get_pid() != std::process::id())
        .map(|process| (process.get_pid(), process.get_name().to_string()))
        .collect();

    if candidates.is_empty() {
        anyhow::bail!("请先启动 QQ 音乐（未找到 QQMusic.exe）");
    }

    // 逐个候选附加并用 init 探活，顺带覆盖「QQ 音乐刚启动、DLL 还没加载」的情况。
    let js = include_str!(".././hook_qq_music.js");
    let mut attached: Vec<(
        u32,
        String,
        &'static Session<'static>,
        Script<'static>,
        String,
    )> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();

    for (pid, name) in candidates {
        let session: &'static Session<'static> = match device.attach(pid) {
            Ok(session) => Box::leak(Box::new(session)),
            Err(err) => {
                reasons.push(format!("pid {pid} ({name}): 附加失败: {err}"));
                continue;
            }
        };
        let mut script_option = frida::ScriptOption::default();
        let mut script = match session.create_script(js, &mut script_option) {
            Ok(script) => script,
            Err(err) => {
                reasons.push(format!("pid {pid} ({name}): 创建脚本失败: {err}"));
                continue;
            }
        };
        if let Err(err) = script.handle_message(Handler) {
            reasons.push(format!("pid {pid} ({name}): 注册消息处理器失败: {err}"));
            continue;
        }
        if let Err(err) = script.load() {
            reasons.push(format!("pid {pid} ({name}): 加载脚本失败: {err}"));
            continue;
        }
        attached.push((pid, name, session, script, String::new()));
    }

    if attached.is_empty() {
        anyhow::bail!("无法附加到 QQ 音乐：\n{}", reasons.join("\n"));
    }

    let deadline = Instant::now() + DLL_WAIT;
    let mut chosen = None;
    'probe: loop {
        for index in 0..attached.len() {
            match probe_init(&mut attached[index].3) {
                Ok(()) => {
                    let entry = attached.swap_remove(index);
                    chosen = Some((entry.2, entry.3));
                    break 'probe;
                }
                Err(err) => attached[index].4 = format!("{err:#}"),
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        println!("[*] 等待 QQMusicCommon.dll 加载…");
        std::thread::sleep(INIT_RETRY_INTERVAL);
    }

    let Some((_session, mut script)) = chosen else {
        for (pid, name, _, _, error) in &attached {
            reasons.push(format!("pid {pid} ({name}): {error}"));
        }
        for (_, _, session, _, _) in attached {
            let _ = session.detach();
        }
        anyhow::bail!("QQMusicCommon.dll 不可用：\n{}", reasons.join("\n"));
    };

    for (_, _, session, _, _) in attached {
        let _ = session.detach();
    }

    if tx.send(Event::Ready).is_err() {
        return Ok(());
    }

    let qq_music_dir = resolve_qq_music_dir()?;

    println!("[*] QQ音乐目录: {}", qq_music_dir.display());

    let output = current_dir()?.join("output");
    if !output.exists() {
        std::fs::create_dir(&output)?;
    }

    let mut ok = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;

    for file in qq_music_dir.read_dir()?.flatten() {
        let path = file.path();
        if path.is_file()
            && let Some(extension) = path.extension().and_then(|s| s.to_str())
        {
            let new_ext = match extension {
                "mflac" => "flac",
                "mgg" => "ogg",
                _ => continue,
            };
            let mut new_file_name = path.clone();
            new_file_name.set_extension(new_ext);
            let new_file_name = new_file_name.file_name().unwrap().to_str().unwrap();
            let new_file_path = output.join(new_file_name);
            if new_file_path.exists() {
                println!("[*] 文件已存在: {} 跳过处理", new_file_path.display());
                skipped += 1;
                continue;
            }
            let md5_file_name = format!("{:x}", md5::compute(new_file_name));
            let tmp_path = output.join(md5_file_name);

            if tx.send(Event::Starting(new_file_name.to_string())).is_err() {
                return Ok(());
            }

            match decrypt_one(&mut script, &path, &tmp_path, new_ext) {
                Ok(size) => match std::fs::rename(&tmp_path, &new_file_path) {
                    Ok(()) => {
                        println!(
                            "[*] 处理文件: {} 完成（{size} 字节）",
                            new_file_path.display()
                        );
                        ok += 1;
                    }
                    Err(err) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        eprintln!("[!] 失败 {new_file_name}: 无法重命名: {err}");
                        failed += 1;
                    }
                },
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp_path);
                    eprintln!("[!] 失败 {new_file_name}: {err:#}");
                    failed += 1;
                }
            }
        }
    }

    let _ = tx.send(Event::Finished {
        ok,
        failed,
        skipped,
    });
    Ok(())
}

fn probe_init(script: &mut Script) -> Result<()> {
    let value = script
        .exports
        .call("init", None)?
        .context("init 未返回结果")?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    anyhow::bail!(
        "{}",
        value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("init 失败")
    );
}

fn decrypt_one(script: &mut Script, src: &Path, tmp: &Path, new_ext: &str) -> Result<u64> {
    let value = script
        .exports
        .call(
            "decrypt",
            Some(json!([
                src.display().to_string(),
                tmp.display().to_string()
            ])),
        )?
        .context("decrypt 未返回结果")?;

    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        anyhow::bail!(
            "{}",
            value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("解密失败")
        );
    }

    let size = value
        .get("size")
        .and_then(Value::as_u64)
        .context("decrypt 未返回 size")?;
    verify_product(tmp, size, new_ext)?;
    if new_ext == "flac" {
        return trim_flac_tail(tmp, size);
    }
    // shortcut: 只处理 FLAC；.mgg 的 OGG 尾部残留未实测，确认结构前保持原样。
    Ok(size)
}

// 报告值先由 verify_product 校验，裁剪后再按新长度校验一次，最后才允许 rename。
fn trim_flac_tail(tmp: &Path, size: u64) -> Result<u64> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(tmp)
        .with_context(|| format!("无法打开临时产物: {}", tmp.display()))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    let Some(trim) = flac_tail::tail_len(&data) else {
        eprintln!("[!] 无法判定 FLAC 尾部残留，保持原样: {}", tmp.display());
        return Ok(size);
    };
    if trim == 0 {
        return Ok(size);
    }
    let trimmed = size - trim as u64;
    file.set_len(trimmed)?;
    drop(file);
    drop(data);
    verify_product(tmp, trimmed, "flac")?;
    println!("[*] 已裁掉 {trim} 字节 FLAC 尾部残留");
    Ok(trimmed)
}

// 校验通过才允许 rename：失败时绝不能留下 0 字节或半成品产物。
fn verify_product(tmp: &Path, size: u64, new_ext: &str) -> Result<()> {
    let len = std::fs::metadata(tmp)
        .with_context(|| format!("临时文件不存在: {}", tmp.display()))?
        .len();
    if len == 0 {
        anyhow::bail!("产物为 0 字节");
    }
    if len != size {
        anyhow::bail!("产物大小 {len} 与解密报告 {size} 不符");
    }

    let mut magic = [0u8; 4];
    std::fs::File::open(tmp)?.read_exact(&mut magic)?;
    let expected: &[u8; 4] = if new_ext == "flac" { b"fLaC" } else { b"OggS" };
    if &magic != expected {
        anyhow::bail!("产物魔数异常: {magic:?}");
    }
    Ok(())
}

fn resolve_qq_music_dir() -> Result<PathBuf> {
    let default_dir = home_dir()
        .context("无法获取home主目录")?
        .join("Music")
        .join("VipSongsDownload");

    print!("解析路径是否使用QQ音乐默认下载路径？(Y/n) ");
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;

    if answer.trim().is_empty() || answer.trim().eq_ignore_ascii_case("y") {
        return Ok(default_dir);
    }

    loop {
        println!("请粘贴要解析的目录路径（支持拖拽）：");
        print!("> ");
        io::stdout().flush()?;

        let mut custom_path = String::new();
        io::stdin().read_line(&mut custom_path)?;
        let custom_path = custom_path.trim();
        let custom_path = custom_path
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(custom_path);
        let custom_path = PathBuf::from(custom_path);

        if !custom_path.exists() {
            println!("[!] 错误：路径不存在，请重新输入。\n");
            continue;
        }

        if !custom_path.is_dir() {
            println!("[!] 错误：输入的路径不是目录，请重新输入。\n");
            continue;
        }
        return Ok(custom_path);
    }
}

struct Handler;
impl frida::ScriptHandler for Handler {
    fn on_message(&mut self, message: &Message, _data: Option<Vec<u8>>) {
        match message {
            Message::Error(err) => eprintln!(
                "[脚本错误] {} ({}:{})",
                err.description, err.file_name, err.line_number
            ),
            Message::Other(value) => eprintln!("[脚本消息] {value}"),
            other => println!("- {other:?}"),
        }
    }
}
