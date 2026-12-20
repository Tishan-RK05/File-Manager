use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::{Aead, Payload}};
use anyhow::{Result, anyhow, ensure};
use argon2::{Argon2, Algorithm, Version, Params};
use serde::{Serialize, Deserialize};
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Write, Seek, SeekFrom}, path::{Path, PathBuf, Component}};
use std::os::windows::fs::MetadataExt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FMVAULT1";
const MAX_HEADER: usize = 65536;
const CHUNK: usize = 1024 * 1024;
const EXT: &str = "fmvault";

#[derive(Serialize, Deserialize)]
struct Header {
    prefix: [u8; 4],
    salt: [u8; 16],
    nonce: [u8; 12],
    wrapped: Vec<u8>,
    recovery_salt: [u8; 16],
    recovery: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Entry { path: String, directory: bool, size: u64 }

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| anyhow!("Secure random generator failed"))?;
    Ok(b)
}
pub fn check_password(p: &str) -> Result<()> {
    ensure!(p.chars().count() >= 12 && p.len() <= 1024, "Use a password of at least 12 characters (maximum 1024 bytes).");
    Ok(())
}
pub fn check_pin(p: &str) -> Result<()> {
    ensure!((6..=32).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()), "Enter 6–32 digits.");
    Ok(())
}
fn derive(secret: &[u8], salt: &[u8;16]) -> Result<Zeroizing<[u8;32]>> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| anyhow!("Invalid key derivation parameters"))?;
    let mut key = Zeroizing::new([0;32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret, salt, &mut *key).map_err(|_| anyhow!("Key derivation failed"))?;
    Ok(key)
}
fn cipher(key: &[u8]) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("Invalid encryption key"))
}
fn crypt(key: &[u8], nonce: [u8;12], aad: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let c = cipher(key)?;
    let n = Nonce::from(nonce);
    let p = Payload { msg: data, aad };
    (if encrypt { c.encrypt(&n, p) } else { c.decrypt(&n, p) })
        .map_err(|_| anyhow!("Incorrect credentials or damaged encrypted data"))
}
fn dpapi(data: &[u8], entropy: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    use windows::{core::PCWSTR, Win32::{Foundation::{LocalFree, HLOCAL}, Security::Cryptography::*}};
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let extra = CRYPT_INTEGER_BLOB { cbData: entropy.len() as u32, pbData: entropy.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if protect {
            CryptProtectData(&input, PCWSTR::null(), Some(&extra), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, None, Some(&extra), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }.map_err(|_| anyhow!("Recovery failed. Both PINs and the original Windows account are required."))?;
        let result = Zeroizing::new(std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec());
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(result)
    }
}
fn pin_key(p1: &str, p2: &str, salt: &[u8;16]) -> Result<Zeroizing<[u8;32]>> {
    check_pin(p1)?; check_pin(p2)?;
    ensure!(p1 != p2, "Recovery PINs must be different.");
    let s = Zeroizing::new(format!("FileManager recovery v1:{p1}:{p2}"));
    derive(s.as_bytes(), salt)
}
fn wrap(header: &mut Header, key: &[u8], password: &str) -> Result<()> {
    check_password(password)?;
    header.salt = random()?;
    header.nonce = random()?;
    let k = derive(password.as_bytes(), &header.salt)?;
    header.wrapped = crypt(&*k, header.nonce, MAGIC, key, true)?;
    Ok(())
}
fn password_key(h: &Header, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(password.len() <= 1024, "Invalid password");
    let k = derive(password.as_bytes(), &h.salt)?;
    Ok(Zeroizing::new(crypt(&*k, h.nonce, MAGIC, &h.wrapped, false)?))
}
fn write_header(w: &mut impl Write, h: &Header) -> Result<()> {
    let b = serde_json::to_vec(h)?;
    ensure!(b.len() <= MAX_HEADER, "Header too large");
    w.write_all(MAGIC)?; w.write_all(&(b.len() as u32).to_le_bytes())?; w.write_all(&b)?;
    Ok(())
}
fn read_header(r: &mut impl Read) -> Result<Header> {
    let mut magic = [0;8]; r.read_exact(&mut magic)?;
    ensure!(&magic == MAGIC, "Not a File Manager encrypted container");
    let mut n = [0;4]; r.read_exact(&mut n)?;
    let n = u32::from_le_bytes(n) as usize;
    ensure!(n <= MAX_HEADER, "Invalid container header");
    let mut b = vec![0;n]; r.read_exact(&mut b)?;
    let h: Header = serde_json::from_slice(&b)?;
    ensure!(h.wrapped.len() == 48 && !h.recovery.is_empty(), "Invalid container header");
    Ok(h)
}
fn frame_nonce(prefix: [u8;4], counter: u64) -> [u8;12] {
    let mut n = [0;12]; n[..4].copy_from_slice(&prefix); n[4..].copy_from_slice(&counter.to_be_bytes()); n
}
fn write_frame(w: &mut impl Write, h: &Header, key: &[u8], index: &mut u64, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= CHUNK, "Frame too large");
    let b = crypt(key, frame_nonce(h.prefix, *index), MAGIC, data, true)?;
    w.write_all(&(b.len() as u32).to_le_bytes())?; w.write_all(&b)?;
    *index = index.checked_add(1).ok_or_else(|| anyhow!("Container too large"))?;
    Ok(())
}
fn read_frame(r: &mut impl Read, h: &Header, key: &[u8], index: &mut u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut n = [0;4]; r.read_exact(&mut n)?;
    let n = u32::from_le_bytes(n) as usize;
    ensure!((16..=CHUNK+16).contains(&n), "Invalid encrypted frame");
    let mut b = vec![0;n]; r.read_exact(&mut b)?;
    let data = crypt(key, frame_nonce(h.prefix, *index), MAGIC, &b, false)?;
    *index = index.checked_add(1).ok_or_else(|| anyhow!("Container too large"))?;
    Ok(Zeroizing::new(data))
}
fn validate_name(s: &str) -> Result<PathBuf> {
    ensure!(!s.is_empty() && s.len() <= 32768, "Invalid item name");
    let mut path = PathBuf::new();
    for part in s.split('/') {
        ensure!(!part.is_empty() && !part.ends_with(['.', ' ']) && !part.contains(['\\', ':', '<', '>', '"', '|', '?', '*']) && !part.chars().any(char::is_control), "Unsafe item name");
        ensure!(matches!(Path::new(part).components().next(), Some(Component::Normal(_))), "Unsafe item name");
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase().replace(['¹', '²', '³'], "1");
        ensure!(!["CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9","CONIN$","CONOUT$"].contains(&stem.as_str()), "Unsupported device name");
        path.push(part);
    }
    Ok(path)
}
fn metadata(path: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(m.file_attributes() & 0x400 == 0 && (m.is_file() || m.is_dir()), "Links, junctions, cloud placeholders and special files are not supported");
    Ok(m)
}
fn add(w: &mut impl Write, h: &Header, key: &[u8], index: &mut u64, source: &Path, relative: &str, depth: usize) -> Result<()> {
    ensure!(depth < 256, "Folder nesting is too deep");
    validate_name(relative)?;
    let md = metadata(source)?;
    let e = Entry { path: relative.to_owned(), directory: md.is_dir(), size: if md.is_file() { md.len() } else { 0 } };
    write_frame(w, h, key, index, &serde_json::to_vec(&e)?)?;
    if md.is_dir() {
        for child in fs::read_dir(source)? {
            let child = child?;
            let name = child.file_name().into_string().map_err(|_| anyhow!("Unsupported file name"))?;
            add(w, h, key, index, &child.path(), &format!("{relative}/{name}"), depth+1)?;
        }
    } else {
        let mut f = File::open(source)?;
        let mut remaining = md.len();
        let mut buf = Zeroizing::new(vec![0; CHUNK]);
        while remaining > 0 {
            let n = remaining.min(CHUNK as u64) as usize;
            f.read_exact(&mut buf[..n])?;
            write_frame(w, h, key, index, &buf[..n])?;
            remaining -= n as u64;
        }
        ensure!(f.read(&mut [0;1])? == 0 && f.metadata()?.modified()? == md.modified()?, "Source changed while being encrypted. Try again.");
    }
    Ok(())
}
fn read_payload(r: &mut impl Read, h: &Header, key: &[u8], output: Option<&Path>) -> Result<()> {
    let mut index = 0;
    loop {
        let frame = read_frame(r,h,key,&mut index)?;
        if frame.is_empty() { ensure!(r.read(&mut [0;1])? == 0, "Unexpected data after container end"); break; }
        let entry: Entry = serde_json::from_slice(&frame)?;
        let relative = validate_name(&entry.path)?;
        let mut file = None;
        if let Some(root) = output {
            let path = root.join(relative);
            if entry.directory { fs::create_dir(path)?; }
            else { file = Some(OpenOptions::new().write(true).create_new(true).open(path)?); }
        }
        if entry.directory { ensure!(entry.size == 0, "Invalid directory entry"); }
        let mut remaining = entry.size;
        while remaining > 0 {
            let bytes = read_frame(r,h,key,&mut index)?;
            ensure!(bytes.len() == remaining.min(CHUNK as u64) as usize, "Invalid file data");
            if let Some(f) = &mut file { f.write_all(&bytes)?; }
            remaining -= bytes.len() as u64;
        }
        if let Some(f) = file { f.sync_all()?; }
    }
    Ok(())
}
fn sibling(path: &Path, suffix: &str) -> Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| anyhow!("Choose a file or folder, not a drive"))?;
    let mut name = name.to_os_string(); name.push(suffix); Ok(path.with_file_name(name))
}
pub fn is_vault(path: &Path) -> bool { path.extension().is_some_and(|x| x.eq_ignore_ascii_case(EXT)) && path.is_file() }
pub fn create(path: &Path, password: &str, pin1: &str, pin2: &str) -> Result<PathBuf> {
    let _ = metadata(path)?;
    let parent = path.parent().ok_or_else(|| anyhow!("Choose a file or folder"))?;
    let name = path.file_name().and_then(|x| x.to_str()).ok_or_else(|| anyhow!("Unsupported file name"))?;
    let dest = sibling(path, ".fmvault")?;
    ensure!(!dest.exists(), "An encrypted copy already exists");
    let key = Zeroizing::new(random::<32>()?);
    let mut h = Header { prefix: random()?, salt: [0;16], nonce: [0;12], wrapped: vec![], recovery_salt: random()?, recovery: vec![] };
    wrap(&mut h, &*key, password)?;
    let recovery = pin_key(pin1,pin2,&h.recovery_salt)?;
    h.recovery = dpapi(&*key, &*recovery, true)?.to_vec();
    ensure!(&*dpapi(&h.recovery, &*recovery, false)? == key.as_slice(), "Recovery verification failed");
    let mut tmp = TempFile::new(parent)?;
    write_header(&mut tmp, &h)?;
    let mut index = 0;
    add(&mut tmp,&h,&*key,&mut index,path,name,0)?;
    write_frame(&mut tmp,&h,&*key,&mut index,&[])?;
    tmp.as_file().sync_all()?;
    tmp.seek(SeekFrom::Start(0))?;
    let verified = read_header(&mut tmp)?;
    let verified_key = password_key(&verified,password)?;
    read_payload(&mut tmp,&verified,&verified_key,None)?;
    tmp.publish(&dest, false)?;
    Ok(dest)
}
pub fn unlock(path: &Path, password: &str) -> Result<PathBuf> {
    metadata(path)?;
    let mut r = File::open(path)?;
    let h = read_header(&mut r)?;
    let key = password_key(&h,password)?;
    let output = TempFolder::new(path.parent().ok_or_else(|| anyhow!("Missing folder"))?)?;
    read_payload(&mut r,&h,&key,Some(output.path()))?;
    Ok(output.keep())
}
pub fn recover(path: &Path, pin1: &str, pin2: &str, password: &str) -> Result<PathBuf> {
    let before = metadata(path)?;
    let mut r = File::open(path)?;
    let mut h = read_header(&mut r)?;
    let start = r.stream_position()?;
    let pin = pin_key(pin1,pin2,&h.recovery_salt)?;
    let key = dpapi(&h.recovery,&*pin,false)?;
    read_payload(&mut r,&h,&key,None)?;
    wrap(&mut h,&key,password)?;
    let mut tmp = TempFile::new(path.parent().ok_or_else(|| anyhow!("Missing folder"))?)?;
    write_header(&mut tmp,&h)?;
    r.seek(SeekFrom::Start(start))?;
    io::copy(&mut r,&mut tmp)?;
    tmp.as_file().sync_all()?;
    tmp.seek(SeekFrom::Start(0))?;
    let vh = read_header(&mut tmp)?;
    let vk = password_key(&vh,password)?;
    read_payload(&mut tmp,&vh,&vk,None)?;
    drop(r);
    let after = metadata(path)?;
    ensure!(before.len() == after.len() && before.modified()? == after.modified()?, "Container changed during recovery");
    tmp.publish(path, true)?;
    Ok(path.to_path_buf())
}

fn fresh(parent: &Path, prefix: &str) -> Result<PathBuf> {
    let b = random::<16>()?;
    let tag: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(parent.join(format!("{prefix}{tag}")))
}
struct TempFile { path: PathBuf, file: Option<File>, published: bool }
impl TempFile {
    fn new(parent: &Path) -> Result<Self> {
        let path = fresh(parent, ".FileManager-encrypting-")?;
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
        Ok(Self { path, file: Some(file), published: false })
    }
    fn as_file(&self) -> &File { self.file.as_ref().unwrap() }
    fn publish(mut self, dest: &Path, replace: bool) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows::{core::PCWSTR, Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH}};
        let src: Vec<u16> = self.path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = dest.as_os_str().encode_wide().chain(Some(0)).collect();
        drop(self.file.take());
        let flags = if replace { MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING } else { MOVEFILE_WRITE_THROUGH };
        unsafe { MoveFileExW(PCWSTR(src.as_ptr()), PCWSTR(dst.as_ptr()), flags)?; }
        self.published = true;
        Ok(())
    }
}
impl Read for TempFile { fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { self.file.as_mut().unwrap().read(b) } }
impl Write for TempFile {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> { self.file.as_mut().unwrap().write(b) }
    fn flush(&mut self) -> io::Result<()> { self.file.as_mut().unwrap().flush() }
}
impl Seek for TempFile { fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> { self.file.as_mut().unwrap().seek(pos) } }
impl Drop for TempFile {
    fn drop(&mut self) { drop(self.file.take()); if !self.published { let _ = fs::remove_file(&self.path); } }
}
struct TempFolder { path: PathBuf, kept: bool }
impl TempFolder {
    fn new(parent: &Path) -> Result<Self> {
        let path = fresh(parent, "FileManager-unlocked-")?;
        fs::create_dir(&path)?;
        Ok(Self { path, kept: false })
    }
    fn path(&self) -> &Path { &self.path }
    fn keep(mut self) -> PathBuf { self.kept = true; self.path.clone() }
}
impl Drop for TempFolder {
    fn drop(&mut self) { if !self.kept { let _ = fs::remove_dir_all(&self.path); } }
}

use gpui_kit::*;
use crate::prompt::{self, Button, Kind};
#[derive(Clone, Copy)]
pub enum Operation { Create, Unlock, Recover }

pub fn dialog(path: PathBuf, op: Operation, window: &mut Window, cx: &mut App) {
    step(path, op, Vec::new(), window, cx);
}
fn step(path: PathBuf, op: Operation, secrets: Vec<Zeroizing<String>>, window: &mut Window, cx: &mut App) {
    let stage = secrets.len();
    let (title, message, placeholder) = match (op,stage) {
        (Operation::Create,0) => ("Lock file or folder", "Create a verified encrypted copy. The original stays untouched and is NOT locked. Test unlocking before manually removing any original. Choose a strong password (12+ characters).", "Password"),
        (Operation::Create,1) => ("Confirm password", "Enter the same password again.", "Confirm password"),
        (Operation::Create,2) => ("Recovery PIN 1", "Choose a PIN of at least 6 digits. Recovery will require both PINs and your current Windows account.", "PIN 1"),
        (Operation::Create,3) => ("Confirm recovery PIN 1", "Re-enter the first PIN.", "PIN 1"),
        (Operation::Create,4) => ("Recovery PIN 2", "Choose a different PIN of at least 6 digits. Longer, random PINs are preferable.", "PIN 2"),
        (Operation::Create,5) => ("Confirm recovery PIN 2", "Re-enter the second PIN. Keep your password and PINs somewhere safe.", "PIN 2"),
        (Operation::Unlock,0) => ("Unlock encrypted copy", "Decrypt into a new folder. The encrypted container remains intact.", "Password"),
        (Operation::Recover,0) => ("Forgot password — PIN 1", "Enter your first recovery PIN. Both PINs will be validated together on this Windows account.", "PIN 1"),
        (Operation::Recover,1) => ("Forgot password — PIN 2", "Enter your second recovery PIN.", "PIN 2"),
        (Operation::Recover,2) => ("New password", "Choose a new password, at least 12 characters.", "New password"),
        (Operation::Recover,3) => ("Confirm new password", "The encrypted file will be verified before its password is changed.", "Confirm password"),
        _ => return,
    };
    let total = match op { Operation::Create => 6, Operation::Unlock => 1, Operation::Recover => 4 };
    prompt::show_secret(title, Some(format!("{}\n\n{}", path.display(), message)), placeholder.into(), vec![
        Button::new(if stage+1 == total { "Continue" } else { "Next" }, Kind::Primary, move |value, window, cx| {
            let v = Zeroizing::new(value.unwrap_or_default());
            let check = match (op,stage) {
                (Operation::Create,0) | (Operation::Recover,2) => check_password(&v),
                (Operation::Create,1 | 3 | 5) | (Operation::Recover,3) => {
                    ensure_match(&v, &secrets[stage-1])
                }
                (Operation::Create,2 | 4) | (Operation::Recover,0 | 1) => check_pin(&v),
                _ => Ok(()),
            };
            check.map_err(|e| e.to_string())?;
            if matches!((op, stage), (Operation::Create,4)) && *v == *secrets[2] { return Err("Choose a different PIN.".into()); }
            let mut next = secrets.clone();
            next.push(v);
            let path = path.clone();
            if matches!((op,stage), (Operation::Recover,1)) {
                window.defer(cx, move |window,cx| verify_recovery(path,next,window,cx));
            } else if stage+1 == total {
                window.defer(cx, move |window,cx| run(path, op, next, window,cx));
            } else {
                window.defer(cx, move |window,cx| step(path,op,next,window,cx));
            }
            Ok(())
        }),
        Button::cancel()
    ],window,cx);
}
fn verify_recovery(path: PathBuf, secrets: Vec<Zeroizing<String>>, window: &mut Window, cx: &mut App) {
    let handle = window.window_handle();
    let probe = path.clone();
    let pins = secrets.clone();
    let task = cx.background_executor().spawn(async move {
        let result = (|| -> Result<()> {
            metadata(&probe)?;
            let mut f = File::open(&probe)?;
            let header = read_header(&mut f)?;
            let pin = pin_key(&pins[0], &pins[1], &header.recovery_salt)?;
            let key = dpapi(&header.recovery, &*pin, false)?;
            ensure!(key.len() == 32, "Invalid recovery data");
            Ok(())
        })();
        result.is_ok()
    });
    cx.spawn(async move |cx| {
        let valid = task.await;
        let _ = cx.update_window(handle, |_,window,cx| {
            if valid {
                step(path, Operation::Recover, secrets, window,cx);
            } else {
                prompt::show("Recovery unsuccessful", Some("Both PINs must be correct, and recovery must use the original Windows account. No changes were made.".into()), None, vec![Button::new("OK",Kind::Primary,|_,_,_| Ok(()))],window,cx);
            }
        });
    }).detach();
}
fn ensure_match(a: &str,b: &str) -> Result<()> {
    ensure!(a == b, "The entries do not match."); Ok(())
}
fn run(path: PathBuf, op: Operation, s: Vec<Zeroizing<String>>, window: &mut Window, cx: &mut App) {
    let handle = window.window_handle();
    let task = cx.background_executor().spawn(async move {
        match op {
            Operation::Create => create(&path,&s[0],&s[2],&s[4]),
            Operation::Unlock => unlock(&path,&s[0]),
            Operation::Recover => recover(&path,&s[0],&s[1],&s[2]),
        }
    });
    prompt::show("File Manager security", Some("Working… Keep File Manager open until the result appears. Large folders may take time.".into()), None, vec![Button::new("Dismiss", Kind::Normal, |_,_,_| Ok(()))],window,cx);
    cx.spawn(async move |cx| {
        let result = task.await;
        let _ = cx.update_window(handle, |_,window,cx| {
            let (title, msg) = match result {
                Ok(path) => ("Completed", format!("{}\n\n{}", path.display(), match op {
                    Operation::Create => "Encrypted copy verified. The original is still unprotected. Test unlocking and back up your container before removing any original.",
                    Operation::Unlock => "Files extracted into this folder. This plaintext copy is not protected.",
                    Operation::Recover => "Password changed successfully. Both recovery PINs remain the same.",
                })),
                Err(e) => ("Operation failed", e.to_string()),
            };
            prompt::show(title, Some(msg), None, vec![Button::new("OK",Kind::Primary,|_,_,_| Ok(()))],window,cx);
        });
    }).detach();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_dangerous_paths() {
        for name in ["../escape", "C:/escape", "foo/../escape", "foo//bar", "NUL", "file:stream", "a\\b", "foo."] {
            assert!(validate_name(name).is_err(), "{name}");
        }
        assert!(validate_name("folder/sub/file.txt").is_ok());
    }
    #[test]
    fn roundtrip_and_recovery() -> Result<()> {
        let temp = TempFolder::new(&std::env::temp_dir())?;
        let source = temp.path().join("example");
        fs::create_dir(&source)?;
        fs::create_dir(source.join("empty"))?;
        let data = vec![0x72; CHUNK+31];
        fs::write(source.join("document.bin"), &data)?;
        let encrypted = create(&source,"correct long password","123456789","987654321")?;
        assert!(source.exists());
        assert!(unlock(&encrypted,"wrong password").is_err());
        assert!(recover(&encrypted,"123456789","111111111","another long password").is_err());
        let out = unlock(&encrypted,"correct long password")?;
        assert_eq!(fs::read(out.join("example/document.bin"))?,data);
        assert!(out.join("example/empty").is_dir());
        recover(&encrypted,"123456789","987654321","another long password")?;
        assert!(unlock(&encrypted,"correct long password").is_err());
        let out = unlock(&encrypted,"another long password")?;
        assert_eq!(fs::read(out.join("example/document.bin"))?,data);
        let mut broken = fs::read(&encrypted)?;
        let end = broken.len()-1;
        broken[end] ^= 1;
        let damaged = temp.path().join("damaged.fmvault");
        fs::write(&damaged, broken)?;
        assert!(unlock(&damaged,"another long password").is_err());
        Ok(())
    }
}

