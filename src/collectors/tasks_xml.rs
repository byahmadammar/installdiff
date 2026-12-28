use std::fs;
use std::io::Read;
use std::path::Path;

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::config::Scope;
use crate::model::{CollectionWarning, ScheduledTask, TaskAction};

/// Maximum file size (16 MiB) read for any single scheduled task XML file.
pub const MAX_TASK_XML_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TASK_DIR_DEPTH: usize = 32;

/// Decodes raw bytes from `schtasks /Query /XML ONE` or a `System32\Tasks` XML file,
/// automatically handling UTF-16LE, UTF-16BE, UTF-8 BOM, and plain UTF-8/ASCII.
pub fn decode_task_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16_le(&bytes[2..]);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16_be(&bytes[2..]);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }

    // Heuristic for BOM-less UTF-16LE (common from Windows tools):
    // ASCII XML starts with '<' (0x3C, 0x00) or whitespace + NUL.
    if bytes.len() >= 4 && bytes.len() % 2 == 0 && bytes[1] == 0 && bytes[3] == 0 {
        return decode_utf16_le(bytes);
    }

    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_be(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Parses a `schtasks /Query /XML ONE` document containing multiple `<Task>` elements.
pub fn parse_schtasks_xml_one(xml: &str) -> Vec<ScheduledTask> {
    parse_schtasks_xml_one_with_warnings(xml).0
}

/// Parses a `schtasks /Query /XML ONE` stream by splitting on `<Task ...>...</Task>` boundaries so
/// a single malformed task records a `CollectionWarning` without discarding remaining tasks.
pub fn parse_schtasks_xml_one_with_warnings(
    xml: &str,
) -> (Vec<ScheduledTask>, Vec<CollectionWarning>) {
    let chunks = split_task_chunks(xml);
    let mut tasks = Vec::new();
    let mut warnings = Vec::new();

    if chunks.is_empty() {
        let trimmed = xml.trim();
        if !trimmed.is_empty() && !trimmed.contains("<Tasks") {
            let (parsed, warn) = parse_single_task_chunk(xml, None, None, "schtasks.exe");
            if let Some(t) = parsed {
                tasks.push(t);
            }
            if let Some(w) = warn {
                warnings.push(w);
            }
        }
    } else {
        for (idx, (comment_uri, chunk)) in chunks.into_iter().enumerate() {
            let label = comment_uri
                .clone()
                .unwrap_or_else(|| format!("schtasks.exe#{}", idx + 1));
            let (parsed, warn) = parse_single_task_chunk(chunk, comment_uri, None, &label);
            if let Some(t) = parsed {
                tasks.push(t);
            }
            if let Some(w) = warn {
                warnings.push(w);
            }
        }
    }

    tasks.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    (tasks, warnings)
}

/// Parses a single Task Scheduler XML file (e.g. from `%SystemRoot%\System32\Tasks`),
/// falling back to `fallback_path` if `<RegistrationInfo><URI>` is absent.
pub fn parse_single_task_xml(xml: &str, fallback_path: &str) -> Option<ScheduledTask> {
    parse_single_task_xml_with_warning(xml, fallback_path).0
}

/// Parses a single Task Scheduler XML file and returns an optional `CollectionWarning` if malformed.
pub fn parse_single_task_xml_with_warning(
    xml: &str,
    fallback_path: &str,
) -> (Option<ScheduledTask>, Option<CollectionWarning>) {
    let chunks = split_task_chunks(xml);
    if let Some((comment_uri, chunk)) = chunks.into_iter().next() {
        return parse_single_task_chunk(chunk, comment_uri, Some(fallback_path), fallback_path);
    }
    parse_single_task_chunk(xml, None, Some(fallback_path), fallback_path)
}

/// Safely collects Scheduled Task XML files from a directory tree (`System32\Tasks`),
/// using `symlink_metadata()` to skip symlinks/junctions and enforcing a 16 MiB file read cap.
pub fn collect_tasks_from_dir(
    root: &Path,
    warnings: &mut Vec<CollectionWarning>,
) -> Vec<ScheduledTask> {
    collect_tasks_from_dir_with_limit(root, MAX_TASK_XML_BYTES, warnings)
}

/// Same as `collect_tasks_from_dir`, parameterized by `max_file_bytes` for deterministic testing.
pub fn collect_tasks_from_dir_with_limit(
    root: &Path,
    max_file_bytes: u64,
    warnings: &mut Vec<CollectionWarning>,
) -> Vec<ScheduledTask> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: root.to_string_lossy().into_owned(),
                    message: "skipped Tasks root because it is a symbolic link or junction"
                        .to_string(),
                });
                return Vec::new();
            }
            if !meta.file_type().is_dir() {
                return Vec::new();
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: root.to_string_lossy().into_owned(),
                message: format!("unable to inspect Tasks directory: {err}"),
            });
            return Vec::new();
        }
    }

    let mut tasks = Vec::new();
    walk_tasks_dir(root, root, 0, max_file_bytes, &mut tasks, warnings);
    tasks.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    tasks
}

fn walk_tasks_dir(
    root: &Path,
    current: &Path,
    depth: usize,
    max_file_bytes: u64,
    out: &mut Vec<ScheduledTask>,
    warnings: &mut Vec<CollectionWarning>,
) {
    if depth > MAX_TASK_DIR_DEPTH {
        warnings.push(CollectionWarning {
            scope: Scope::ScheduledTasks,
            target: current.to_string_lossy().into_owned(),
            message: format!("skipped Tasks subtree exceeding max depth {MAX_TASK_DIR_DEPTH}"),
        });
        return;
    }

    let entries = match fs::read_dir(current) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: current.to_string_lossy().into_owned(),
                message: format!("unable to scan tasks folder: {err}"),
            });
            return;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: current.to_string_lossy().into_owned(),
                    message: format!("unable to read tasks folder entry: {err}"),
                });
                continue;
            }
        };

        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: path.to_string_lossy().into_owned(),
                    message: format!("unable to inspect task entry: {err}"),
                });
                continue;
            }
        };

        let ft = meta.file_type();
        if ft.is_symlink() {
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: path.to_string_lossy().into_owned(),
                message: "skipped symlink or reparse point in Tasks directory".to_string(),
            });
            continue;
        }

        if ft.is_dir() {
            walk_tasks_dir(root, &path, depth + 1, max_file_bytes, out, warnings);
        } else if ft.is_file() {
            if meta.len() > max_file_bytes {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: path.to_string_lossy().into_owned(),
                    message: format!(
                        "skipped scheduled task XML exceeding {max_file_bytes} byte cap ({} bytes)",
                        meta.len()
                    ),
                });
                continue;
            }

            let file = match fs::File::open(&path) {
                Ok(f) => f,
                Err(err) => {
                    warnings.push(CollectionWarning {
                        scope: Scope::ScheduledTasks,
                        target: path.to_string_lossy().into_owned(),
                        message: format!("unable to open task XML file: {err}"),
                    });
                    continue;
                }
            };

            let mut bytes = Vec::new();
            let read_res = file
                .take(max_file_bytes.saturating_add(1))
                .read_to_end(&mut bytes);
            if let Err(err) = read_res {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: path.to_string_lossy().into_owned(),
                    message: format!("unable to read task XML file: {err}"),
                });
                continue;
            }
            if (bytes.len() as u64) > max_file_bytes {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: path.to_string_lossy().into_owned(),
                    message: format!(
                        "skipped scheduled task XML exceeding {max_file_bytes} byte cap"
                    ),
                });
                continue;
            }

            let xml = decode_task_xml_bytes(&bytes);
            let rel = path.strip_prefix(root).map_or_else(
                |_| path.to_string_lossy().into_owned(),
                |p| format!("\\{}", p.to_string_lossy().replace('/', "\\")),
            );
            let (task_opt, warn_opt) = parse_single_task_xml_with_warning(&xml, &rel);
            if let Some(w) = warn_opt {
                warnings.push(w);
            }
            if let Some(task) = task_opt {
                out.push(task);
            }
        }
    }
}

/// Splits an XML stream into individual `(Option<preceding_comment_uri>, task_xml_slice)` pairs.
fn split_task_chunks(xml: &str) -> Vec<(Option<String>, &str)> {
    let bytes = xml.as_bytes();
    let mut chunks = Vec::new();
    let mut pending_comment_uri: Option<String> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if xml[i..].starts_with("<!--") {
            let (inner_end, next_pos) = find_comment_end(xml, i + 4);
            let trimmed = xml[i + 4..inner_end].trim();
            if trimmed.starts_with('\\') {
                pending_comment_uri = Some(trimmed.to_string());
            }
            i = next_pos;
            continue;
        }
        if xml[i..].starts_with("<![CDATA[") {
            i = find_cdata_end(xml, i + 9);
            continue;
        }
        if let Some((tag_end, self_closing)) = match_task_open_tag(xml, i) {
            if self_closing {
                chunks.push((pending_comment_uri.take(), &xml[i..tag_end]));
                i = tag_end;
                continue;
            }
            // Scan forward until matching </Task> (or truncated at next <Task> / </Tasks> / EOF).
            let mut j = tag_end;
            let mut chunk_end = xml.len();
            let mut next_pos = xml.len();
            let mut trailing_comment_uri: Option<String> = None;
            while j < bytes.len() {
                if bytes[j] != b'<' {
                    j += 1;
                    continue;
                }
                if xml[j..].starts_with("<!--") {
                    let (inner_end, comment_next) = find_comment_end(xml, j + 4);
                    let trimmed = xml[j + 4..inner_end].trim();
                    if trimmed.starts_with('\\') {
                        trailing_comment_uri = Some(trimmed.to_string());
                    }
                    j = comment_next;
                    continue;
                }
                if xml[j..].starts_with("<![CDATA[") {
                    j = find_cdata_end(xml, j + 9);
                    continue;
                }
                if let Some(close_end) = match_task_close_tag(xml, j) {
                    chunk_end = close_end;
                    next_pos = close_end;
                    trailing_comment_uri = None;
                    break;
                }
                if match_task_open_tag(xml, j).is_some() {
                    // Truncated/unclosed previous <Task>: stop before the next <Task> so we don't swallow it.
                    chunk_end = j;
                    next_pos = j;
                    break;
                }
                j += 1;
            }
            chunks.push((pending_comment_uri.take(), &xml[i..chunk_end]));
            if trailing_comment_uri.is_some() {
                pending_comment_uri = trailing_comment_uri;
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }

    chunks
}

fn find_comment_end(xml: &str, from: usize) -> (usize, usize) {
    xml[from..]
        .find("-->")
        .map_or((xml.len(), xml.len()), |rel| (from + rel, from + rel + 3))
}

fn find_cdata_end(xml: &str, from: usize) -> usize {
    xml[from..]
        .find("]]>")
        .map_or(xml.len(), |rel| from + rel + 3)
}

fn match_task_open_tag(xml: &str, pos: usize) -> Option<(usize, bool)> {
    let rest = &xml[pos..];
    let after_lt = rest.strip_prefix('<')?;
    let bytes = after_lt.as_bytes();
    if bytes.is_empty() || matches!(bytes[0], b'/' | b'!' | b'?') {
        return None;
    }

    // Match `Task` or `<prefix>:Task`
    let name_len = bytes
        .iter()
        .take_while(|&&b| !b.is_ascii_whitespace() && b != b'>' && b != b'/')
        .count();
    let tag_name = &after_lt[..name_len];
    let local = match tag_name.rsplit_once(':') {
        Some((_, l)) => l,
        None => tag_name,
    };
    if local != "Task" {
        return None;
    }

    // Find closing `>` respecting attribute quotes.
    let mut k = 1 + name_len;
    let rbytes = rest.as_bytes();
    let mut quote: Option<u8> = None;
    while k < rbytes.len() {
        let b = rbytes[k];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => {
                    let self_closing = k > 0 && rbytes[k - 1] == b'/';
                    return Some((pos + k + 1, self_closing));
                }
                b'<' => return Some((pos + k, false)),
                _ => {}
            },
        }
        k += 1;
    }
    Some((xml.len(), false))
}

fn match_task_close_tag(xml: &str, pos: usize) -> Option<usize> {
    let rest = &xml[pos..];
    let after_slash = rest.strip_prefix("</")?;
    let bytes = after_slash.as_bytes();
    let name_len = bytes
        .iter()
        .take_while(|&&b| !b.is_ascii_whitespace() && b != b'>')
        .count();
    let tag_name = &after_slash[..name_len];
    let local = match tag_name.rsplit_once(':') {
        Some((_, l)) => l,
        None => tag_name,
    };
    if local != "Task" {
        return None;
    }
    let mut k = name_len;
    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
        k += 1;
    }
    if k < bytes.len() && bytes[k] == b'>' {
        Some(pos + 2 + k + 1)
    } else {
        None
    }
}

#[derive(Default)]
struct TaskBuilder {
    path: Option<String>,
    enabled: Option<bool>,
    author: Option<String>,
    description: Option<String>,
    user_id: Option<String>,
    run_level: Option<String>,
    triggers: Vec<String>,
    actions: Vec<TaskAction>,
    // Current action scratch fields
    exec_command: Option<String>,
    exec_arguments: Option<String>,
    exec_workdir: Option<String>,
    com_clsid: Option<String>,
    com_data: Option<String>,
}

impl TaskBuilder {
    fn reset_action_scratch(&mut self) {
        self.exec_command = None;
        self.exec_arguments = None;
        self.exec_workdir = None;
        self.com_clsid = None;
        self.com_data = None;
    }

    fn finish(
        self,
        comment_uri: Option<String>,
        fallback_path: Option<&str>,
    ) -> Option<ScheduledTask> {
        let raw_path = self
            .path
            .or(comment_uri)
            .or_else(|| fallback_path.map(ToString::to_string))?;
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return None;
        }
        let normalized_path = if trimmed.starts_with('\\') {
            trimmed.to_string()
        } else {
            format!("\\{trimmed}")
        };

        Some(ScheduledTask {
            path: normalized_path,
            // Per Microsoft Task Scheduler XML schema, Settings/Enabled defaults to true.
            enabled: self.enabled.unwrap_or(true),
            author: non_empty(self.author),
            description: non_empty(self.description),
            user_id: non_empty(self.user_id),
            run_level: non_empty(self.run_level),
            triggers: self.triggers,
            actions: self.actions,
        })
    }
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn parse_single_task_chunk(
    xml: &str,
    initial_comment_uri: Option<String>,
    fallback_path: Option<&str>,
    warning_target: &str,
) -> (Option<ScheduledTask>, Option<CollectionWarning>) {
    let mut reader = Reader::from_str(xml);
    // Keep trim_text(false) so whitespace adjacent to XML entities (Event::GeneralRef)
    // is preserved; outer whitespace is trimmed once per element on Event::End.
    reader.config_mut().check_end_names = true;

    let mut stack: Vec<String> = Vec::new();
    let mut current_task: Option<TaskBuilder> = None;
    let mut pending_comment_uri: Option<String> = initial_comment_uri;
    let mut text_buf = String::new();
    let mut finished_task: Option<ScheduledTask> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Comment(e)) => {
                if current_task.is_none() {
                    let comment = e.xml10_content();
                    let trimmed = comment.trim();
                    if trimmed.starts_with('\\') {
                        pending_comment_uri = Some(trimmed.to_string());
                    }
                }
            }
            Ok(Event::Start(e)) => {
                let tag = local_tag_name(e.name().as_ref());
                text_buf.clear();

                if tag == "Task" {
                    current_task = Some(TaskBuilder::default());
                } else if let Some(task) = current_task.as_mut() {
                    if stack.last().map(String::as_str) == Some("Triggers") {
                        task.triggers.push(tag.clone());
                    } else if stack.last().map(String::as_str) == Some("Actions")
                        && matches!(tag.as_str(), "Exec" | "ComHandler")
                    {
                        task.reset_action_scratch();
                    }
                }

                stack.push(tag);
            }
            Ok(Event::Empty(e)) => {
                let tag = local_tag_name(e.name().as_ref());
                if tag == "Task" && current_task.is_none() {
                    finished_task =
                        TaskBuilder::default().finish(pending_comment_uri.take(), fallback_path);
                    break;
                }
                if let Some(task) = current_task.as_mut()
                    && stack.last().map(String::as_str) == Some("Triggers")
                {
                    task.triggers.push(tag);
                }
            }
            Ok(Event::Text(e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    text_buf.push(ch);
                } else if let Some(resolved) = quick_xml::escape::resolve_xml_entity(e.as_ref()) {
                    text_buf.push_str(resolved);
                }
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(e.as_ref());
            }
            Ok(Event::End(e)) => {
                let tag = local_tag_name(e.name().as_ref());
                let text = text_buf.trim().to_string();
                text_buf.clear();

                let parent = if stack.len() >= 2 {
                    Some(stack[stack.len() - 2].as_str())
                } else {
                    None
                };

                if let Some(task) = current_task.as_mut() {
                    match (parent, tag.as_str()) {
                        (Some("RegistrationInfo"), "URI") if !text.is_empty() => {
                            task.path = Some(text);
                        }
                        (Some("RegistrationInfo"), "Author") if !text.is_empty() => {
                            task.author = Some(text);
                        }
                        (Some("RegistrationInfo"), "Description") if !text.is_empty() => {
                            task.description = Some(text);
                        }
                        (Some("Principal"), "UserId" | "GroupId") if !text.is_empty() => {
                            if task.user_id.is_none() {
                                task.user_id = Some(text);
                            }
                        }
                        (Some("Principal"), "RunLevel") if !text.is_empty() => {
                            task.run_level = Some(text);
                        }
                        (Some("Settings"), "Enabled") if !text.is_empty() => {
                            task.enabled = Some(text.eq_ignore_ascii_case("true"));
                        }
                        (Some("Exec"), "Command") if !text.is_empty() => {
                            task.exec_command = Some(text);
                        }
                        (Some("Exec"), "Arguments") if !text.is_empty() => {
                            task.exec_arguments = Some(text);
                        }
                        (Some("Exec"), "WorkingDirectory") if !text.is_empty() => {
                            task.exec_workdir = Some(text);
                        }
                        (Some("ComHandler"), "ClassId") if !text.is_empty() => {
                            task.com_clsid = Some(text);
                        }
                        (Some("ComHandler"), "Data") if !text.is_empty() => {
                            task.com_data = Some(text);
                        }
                        (Some("Actions"), "Exec") => {
                            if let Some(command) = task.exec_command.take() {
                                task.actions.push(TaskAction::Exec {
                                    command,
                                    arguments: task.exec_arguments.take(),
                                    working_directory: task.exec_workdir.take(),
                                });
                            }
                            task.reset_action_scratch();
                        }
                        (Some("Actions"), "ComHandler") => {
                            if let Some(class_id) = task.com_clsid.take() {
                                task.actions.push(TaskAction::ComHandler {
                                    class_id,
                                    data: task.com_data.take(),
                                });
                            }
                            task.reset_action_scratch();
                        }
                        (Some("Actions"), other) => {
                            task.actions.push(TaskAction::Other {
                                action_type: other.to_string(),
                                detail: if text.is_empty() { None } else { Some(text) },
                            });
                        }
                        _ => {}
                    }
                }

                if tag == "Task" {
                    finished_task = current_task.take().and_then(|builder| {
                        builder.finish(pending_comment_uri.take(), fallback_path)
                    });
                    break;
                }

                if let Some(pos) = stack.iter().rposition(|name| name == &tag) {
                    stack.truncate(pos);
                }
            }
            Ok(Event::Eof) => {
                if current_task.is_some() {
                    let target = current_task
                        .as_ref()
                        .and_then(|t| t.path.clone())
                        .or(pending_comment_uri)
                        .unwrap_or_else(|| warning_target.to_string());
                    return (
                        None,
                        Some(CollectionWarning {
                            scope: Scope::ScheduledTasks,
                            target,
                            message: "truncated or unclosed scheduled task XML element skipped"
                                .to_string(),
                        }),
                    );
                }
                break;
            }
            Err(err) => {
                let target = current_task
                    .as_ref()
                    .and_then(|t| t.path.clone())
                    .or(pending_comment_uri)
                    .unwrap_or_else(|| warning_target.to_string());
                return (
                    None,
                    Some(CollectionWarning {
                        scope: Scope::ScheduledTasks,
                        target,
                        message: format!("malformed scheduled task XML skipped: {err}"),
                    }),
                );
            }
            _ => {}
        }
    }

    (finished_task, None)
}

fn local_tag_name(raw: &str) -> String {
    match raw.rsplit_once(':') {
        Some((_, local)) => local.to_string(),
        None => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_named_and_numeric_entities_in_task_fields() {
        let xml = r#"<!-- \Vendor\EscapedTask -->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Alice &amp; Bob</Author>
    <Description>Check &lt;a&gt; &#38; &#x22;quoted&#x22;</Description>
  </RegistrationInfo>
  <Actions>
    <Exec>
      <Command>C:\Tools\app.exe</Command>
      <Arguments>--flag=&quot;a &amp; b&quot;</Arguments>
    </Exec>
  </Actions>
</Task>"#;

        let tasks = parse_schtasks_xml_one(xml);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].path, r"\Vendor\EscapedTask");
        assert_eq!(tasks[0].author.as_deref(), Some("Alice & Bob"));
        assert_eq!(
            tasks[0].description.as_deref(),
            Some("Check <a> & \"quoted\"")
        );
        assert_eq!(
            tasks[0].actions,
            vec![TaskAction::Exec {
                command: r"C:\Tools\app.exe".to_string(),
                arguments: Some("--flag=\"a & b\"".to_string()),
                working_directory: None,
            }]
        );
    }

    #[test]
    fn malformed_task_in_stream_records_warning_without_discarding_other_tasks() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
<!-- \Vendor\FirstOk -->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions><Exec><Command>first.exe</Command></Exec></Actions>
</Task>
<!-- \Vendor\BrokenMismatched -->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>Broken</WrongClose></RegistrationInfo>
</Task>
<!-- \Vendor\TruncatedTask -->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\Vendor\TruncatedTask</URI>
<!-- \Vendor\ThirdOk -->
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions><Exec><Command>third.exe</Command></Exec></Actions>
</Task>
</Tasks>"#;

        let (tasks, warnings) = parse_schtasks_xml_one_with_warnings(xml);
        assert_eq!(tasks.len(), 2, "valid tasks must survive malformed tasks");
        assert_eq!(tasks[0].path, r"\Vendor\FirstOk");
        assert_eq!(tasks[1].path, r"\Vendor\ThirdOk");
        assert_eq!(
            warnings.len(),
            2,
            "expected warnings for both broken/truncated tasks, got: {warnings:?}"
        );
    }

    #[test]
    fn collect_tasks_from_dir_skips_symlinks_and_enforces_size_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let tasks_root = tmp.path().join("Tasks");
        let outside_dir = tmp.path().join("Outside");
        fs::create_dir_all(&tasks_root).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        fs::write(
            tasks_root.join("ValidTask"),
            r"<Task><Actions><Exec><Command>ok.exe</Command></Exec></Actions></Task>",
        )
        .unwrap();
        fs::write(
            tasks_root.join("MalformedTask"),
            r"<Task><Actions><Exec></WrongTag></Task>",
        )
        .unwrap();
        fs::write(tasks_root.join("TooBigTask"), vec![b' '; 1024]).unwrap();
        fs::write(
            outside_dir.join("SecretOutside"),
            r"<Task><Actions><Exec><Command>outside.exe</Command></Exec></Actions></Task>",
        )
        .unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside_dir.join("SecretOutside"),
                tasks_root.join("LinkedFile"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_dir, tasks_root.join("LinkedDir")).unwrap();
        }

        let mut warnings = Vec::new();
        let tasks = collect_tasks_from_dir_with_limit(&tasks_root, 512, &mut warnings);

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].path, r"\ValidTask");
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("exceeding 512 byte cap")),
            "missing size cap warning: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("malformed scheduled task XML")),
            "missing malformed XML warning: {warnings:?}"
        );
        #[cfg(unix)]
        assert!(
            warnings
                .iter()
                .filter(|w| w.message.contains("symlink"))
                .count()
                >= 2,
            "missing symlink skip warnings: {warnings:?}"
        );
    }

    #[test]
    fn unclosed_multibyte_utf8_comments_do_not_panic() {
        for xml in [
            "<!-- éé",
            "<!-- مجلد",
            "<Task><!-- éé",
            "<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task><!-- éé",
            "<!-- \\Vendor\\Ok\n",
        ] {
            let (_tasks, _warnings) = parse_schtasks_xml_one_with_warnings(xml);
        }

        // Unclosed comment with trailing ASCII text must not drop the last 3 bytes.
        let (tasks, warnings) = parse_schtasks_xml_one_with_warnings("<Task><!-- \\Vendor\\Keep");
        assert_eq!(tasks.len(), 0);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].target, "schtasks.exe#1");

        // Valid task followed by unclosed UTF-8 comment keeps the valid task intact.
        let (tasks2, warnings2) = parse_schtasks_xml_one_with_warnings(
            "<!-- \\Vendor\\Ok --><Task><Actions><Exec><Command>ok.exe</Command></Exec></Actions></Task><!-- éé",
        );
        assert_eq!(tasks2.len(), 1);
        assert_eq!(tasks2[0].path, r"\Vendor\Ok");
        assert_eq!(warnings2.len(), 0);
    }
}
