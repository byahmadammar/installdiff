use serde::{Deserialize, Serialize};

/// An action configured on a Windows Scheduled Task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskAction {
    Exec {
        command: String,
        arguments: Option<String>,
        working_directory: Option<String>,
    },
    ComHandler {
        class_id: String,
        data: Option<String>,
    },
    Other {
        action_type: String,
        detail: Option<String>,
    },
}

impl TaskAction {
    /// Compact one-line summary of the task action for diff reports.
    pub fn summary(&self) -> String {
        match self {
            Self::Exec {
                command, arguments, ..
            } => match arguments {
                Some(args) if !args.is_empty() => format!("{command} {args}"),
                _ => command.clone(),
            },
            Self::ComHandler { class_id, data } => match data {
                Some(d) if !d.is_empty() => format!("COM {class_id} ({d})"),
                _ => format!("COM {class_id}"),
            },
            Self::Other {
                action_type,
                detail,
            } => match detail {
                Some(d) if !d.is_empty() => format!("{action_type}: {d}"),
                _ => action_type.clone(),
            },
        }
    }
}

/// A Windows Scheduled Task captured from Task Scheduler XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTask {
    /// Full task URI/path (e.g. `\Microsoft\Windows\UpdateOrchestrator\...` or `\MyVendor\Updater`).
    pub path: String,
    pub enabled: bool,
    pub author: Option<String>,
    pub description: Option<String>,
    pub user_id: Option<String>,
    pub run_level: Option<String>,
    /// Concise trigger type descriptions (e.g. `LogonTrigger`, `CalendarTrigger`, `BootTrigger`).
    pub triggers: Vec<String>,
    pub actions: Vec<TaskAction>,
}

impl ScheduledTask {
    /// Summarizes all configured actions on a single line.
    pub fn actions_summary(&self) -> String {
        if self.actions.is_empty() {
            return "(no actions)".to_string();
        }
        self.actions
            .iter()
            .map(TaskAction::summary)
            .collect::<Vec<_>>()
            .join(" ; ")
    }
}
