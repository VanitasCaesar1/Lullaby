use serde::{Deserialize, Serialize};

/// A scope definition with metadata for consent screens
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeDefinition {
    pub name: String,
    pub description: String,
    pub category: ScopeCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeCategory {
    Identity,
    Account,
    Api,
}

/// All available scopes in Treato ID
pub fn all_scopes() -> Vec<ScopeDefinition> {
    vec![
        ScopeDefinition {
            name: "openid".into(),
            description: "Verify your identity".into(),
            category: ScopeCategory::Identity,
        },
        ScopeDefinition {
            name: "profile".into(),
            description: "Access your name and avatar".into(),
            category: ScopeCategory::Identity,
        },
        ScopeDefinition {
            name: "email".into(),
            description: "Access your email address".into(),
            category: ScopeCategory::Identity,
        },
        ScopeDefinition {
            name: "phone".into(),
            description: "Access your phone number".into(),
            category: ScopeCategory::Identity,
        },
        ScopeDefinition {
            name: "offline_access".into(),
            description: "Stay signed in with a refresh token".into(),
            category: ScopeCategory::Account,
        },
        ScopeDefinition {
            name: "groups".into(),
            description: "Access your group memberships".into(),
            category: ScopeCategory::Account,
        },
        ScopeDefinition {
            name: "groups:write".into(),
            description: "Manage your groups".into(),
            category: ScopeCategory::Account,
        },
        ScopeDefinition {
            name: "admin".into(),
            description: "Administrative access".into(),
            category: ScopeCategory::Api,
        },
    ]
}

/// Check if a scope name is valid
pub fn is_valid_scope(scope: &str) -> bool {
    all_scopes().iter().any(|s| s.name == scope)
}
