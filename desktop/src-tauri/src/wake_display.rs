//! Volatile presentation data only. SSH always uses the freshly validated Wake
//! response, never the address returned by the connection list.
use crate::config::SshConnection;
use crate::wake::{Resolution, WakeConfig};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DisplayEndpoint {
    host: String,
    port: u16,
}

struct Entry {
    started: Instant,
    workspace: WakeConfig,
    endpoint: Option<DisplayEndpoint>,
}

#[derive(Default)]
pub(crate) struct WakeDisplay(Mutex<HashMap<String, Entry>>);

impl WakeDisplay {
    pub fn get(&self, conn: &SshConnection) -> Option<DisplayEndpoint> {
        let wake = conn.wake.as_ref()?;
        let data = self.0.lock().unwrap_or_else(|e| e.into_inner());
        data.get(&conn.id)
            .filter(|entry| &entry.workspace == wake)
            .and_then(|entry| entry.endpoint.clone())
    }

    pub fn forget(&self, id: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    /// Return true only for visible changes. A slow older probe must not
    /// overwrite an address obtained by a newer request for the same workspace.
    pub fn update(
        &self,
        id: &str,
        workspace: WakeConfig,
        started: Instant,
        result: Option<&Resolution>,
    ) -> bool {
        let endpoint = match result {
            Some(Resolution::Ready(e)) => Some(DisplayEndpoint {
                host: e.host.clone(),
                port: e.port,
            }),
            _ => None,
        };
        let mut data = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let changed = if let Some(old) = data.get(id) {
            if old.workspace == workspace && old.started > started {
                return false;
            }
            old.workspace != workspace || old.endpoint != endpoint
        } else {
            endpoint.is_some()
        };
        data.insert(
            id.to_string(),
            Entry {
                started,
                workspace,
                endpoint,
            },
        );
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake::{AuthKind, Endpoint, State};
    use std::time::Duration;

    #[test]
    fn address_is_ephemeral_ordered_and_scoped_to_the_pinned_workspace() {
        let display = WakeDisplay::default();
        let mut c = SshConnection {
            id: "test".into(),
            host: "old.example".into(),
            wake: Some(WakeConfig {
                workspace_id: "test".into(),
                wake_base_url: "https://wake.example".into(),
                host_key: "pin".into(),
                wake_auth: AuthKind::SshSig,
            }),
            ..Default::default()
        };
        let workspace = c.wake.clone().unwrap();
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let ready = Resolution::Ready(Endpoint {
            host: "192.0.2.33".into(),
            port: 2222,
            host_key: "pin".into(),
        });
        assert!(display.get(&c).is_none());
        assert!(display.update(&c.id, workspace.clone(), later, Some(&ready)));
        assert!(!display.update(&c.id, workspace.clone(), later, Some(&ready)));
        assert!(!display.update(&c.id, workspace.clone(), now, None));
        assert_eq!(display.get(&c).unwrap().host, "192.0.2.33");
        assert_eq!(c.host, "old.example");
        c.wake.as_mut().unwrap().workspace_id.push('2');
        assert!(display.get(&c).is_none());
        c.wake = Some(workspace.clone());
        assert!(display.update(
            &c.id,
            workspace.clone(),
            later,
            Some(&Resolution::NotReady(State::Stopped))
        ));
        assert!(display.get(&c).is_none());
        assert!(display.update(&c.id, workspace.clone(), later, Some(&ready)));
        assert!(display.update(&c.id, workspace.clone(), later, None));
        assert!(display.get(&c).is_none());
        display.update(&c.id, workspace, later, Some(&ready));
        display.forget(&c.id);
        assert!(display.get(&c).is_none());
    }
}
