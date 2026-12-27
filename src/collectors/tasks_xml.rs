use quick_xml::Reader;
use quick_xml::events::Event;

use crate::model::{ScheduledTask, TaskAction};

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
    parse_tasks_xml_internal(xml, None)
}

/// Parses a single Task Scheduler XML file (e.g. from `%SystemRoot%\System32\Tasks`),
/// falling back to `fallback_path` if `<RegistrationInfo><URI>` is absent.
pub fn parse_single_task_xml(xml: &str, fallback_path: &str) -> Option<ScheduledTask> {
    parse_tasks_xml_internal(xml, Some(fallback_path))
        .into_iter()
        .next()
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

fn parse_tasks_xml_internal(xml: &str, fallback_path: Option<&str>) -> Vec<ScheduledTask> {
    let mut reader = Reader::from_str(xml);
    // Keep trim_text(false) so whitespace adjacent to XML entities (Event::GeneralRef)
    // is preserved; outer whitespace is trimmed once per element on Event::End.
    // Tolerate minor formatting variations in third-party task XML.
    reader.config_mut().check_end_names = false;

    let mut tasks = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current_task: Option<TaskBuilder> = None;
    let mut pending_comment_uri: Option<String> = None;
    let mut text_buf = String::new();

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
                    if let Some(finished) = current_task.take().and_then(|builder| {
                        builder.finish(pending_comment_uri.take(), fallback_path)
                    }) {
                        tasks.push(finished);
                    }
                }

                // Pop matching element from stack.
                if let Some(pos) = stack.iter().rposition(|name| name == &tag) {
                    stack.truncate(pos);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    tasks.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    tasks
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
}
