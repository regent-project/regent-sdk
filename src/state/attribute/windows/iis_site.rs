//! `IisSite`: an IIS web site (like DSC's `Website`, Ansible's
//! `win_iis_website`). Feature `windows`.
//!
//! ```yaml
//! Attributes:
//!   - Name: myapp-site
//!     Detail: !IisSite
//!       Name: MyApp
//!       State: Started              # Present | Started | Stopped | Absent
//!       PhysicalPath: 'D:\sites\myapp'
//!       ApplicationPool: MyAppPool
//!       Bindings:
//!         - { Protocol: http, Port: 80, HostName: myapp.example.com }
//!         - Protocol: https
//!           Port: 443
//!           HostName: myapp.example.com
//!           Sni: true
//!           CertificateThumbprint: 3F2A…    # in Cert:\LocalMachine\<CertificateStore>
//! ```
//!
//! Only the keys given are managed; `Bindings` is the whole list (others
//! are removed). Creating a site needs `PhysicalPath` and `Bindings`.
//! Certificates are bound through the `WebAdministration` module only (not
//! with appcmd).

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::{
    ApplyDesiredState, AssessCompliance, InternalOperationOutcome, RetryDelay, Timeout,
};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::windows::{
    check_windows, iis_script, json_of, outcome, powershell, quote, windows_only,
};
use crate::state::attribute::{Become, Remediation, RemediationsList, Transport};
use crate::state::compliance::AttributeComplianceAssessment;

const WHAT: &str = "IisSite";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SiteState {
    /// Exists, running or not.
    Present,
    Started,
    Stopped,
    Absent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IisBinding {
    /// `http` or `https`.
    #[serde(default = "http")]
    pub protocol: String,
    /// `*` = every address.
    #[serde(default = "every_address")]
    pub ip_address: String,
    pub port: u16,
    /// Empty = every host name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_name: String,
    /// Server Name Indication (https with a host name).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sni: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_thumbprint: Option<String>,
    /// Store under `Cert:\LocalMachine` (default `My`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_store: Option<String>,
}

fn http() -> String {
    "http".to_string()
}

fn every_address() -> String {
    "*".to_string()
}

impl IisBinding {
    pub fn http(port: u16, host_name: &str) -> Self {
        Self {
            protocol: http(),
            ip_address: every_address(),
            port,
            host_name: host_name.to_string(),
            sni: false,
            certificate_thumbprint: None,
            certificate_store: None,
        }
    }

    pub fn https(port: u16, host_name: &str, thumbprint: &str) -> Self {
        Self {
            protocol: "https".to_string(),
            sni: !host_name.is_empty(),
            certificate_thumbprint: Some(thumbprint.to_string()),
            ..Self::http(port, host_name)
        }
    }

    /// IIS's `bindingInformation`: `<address>:<port>:<host name>`.
    pub fn information(&self) -> String {
        format!("{}:{}:{}", self.ip_address, self.port, self.host_name)
    }

    fn ssl_flags(&self) -> u32 {
        u32::from(self.sni)
    }

    fn store(&self) -> String {
        self.certificate_store
            .clone()
            .unwrap_or_else(|| "My".to_string())
    }

    /// What IIS compares: protocol, binding information, SNI.
    fn key(&self) -> (String, String, u32) {
        (
            self.protocol.to_ascii_lowercase(),
            self.information().to_ascii_lowercase(),
            if self.protocol.eq_ignore_ascii_case("https") {
                self.ssl_flags()
            } else {
                0
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IisSiteDesiredState {
    pub name: String,
    pub state: SiteState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_pool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bindings: Option<Vec<IisBinding>>,
}

/// What the host says of the site.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SiteFacts {
    pub exists: bool,
    pub state: String,
    pub physical_path: String,
    pub application_pool: String,
    #[serde(deserialize_with = "bindings")]
    pub bindings: Vec<BindingFacts>,
    /// Read through the module: certificates are known.
    pub module: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BindingFacts {
    pub protocol: String,
    pub binding_information: String,
    pub ssl_flags: u32,
    pub certificate_hash: String,
}

fn bindings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<BindingFacts>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<BindingFacts>),
        One(BindingFacts),
        Nothing(()),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(many) => many,
        OneOrMany::One(one) => vec![one],
        OneOrMany::Nothing(()) => Vec::new(),
    })
}

fn same_path(a: &str, b: &str) -> bool {
    a.trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case(b.trim_end_matches(['\\', '/']))
}

impl IisSiteDesiredState {
    pub fn new(name: &str, state: SiteState) -> Self {
        Self {
            name: name.to_string(),
            state,
            physical_path: None,
            application_pool: None,
            bindings: None,
        }
    }

    pub fn started(name: &str) -> Self {
        Self::new(name, SiteState::Started)
    }

    pub fn with_physical_path(mut self, path: &str) -> Self {
        self.physical_path = Some(path.to_string());
        self
    }

    pub fn with_application_pool(mut self, pool: &str) -> Self {
        self.application_pool = Some(pool.to_string());
        self
    }

    pub fn with_bindings(mut self, bindings: Vec<IisBinding>) -> Self {
        self.bindings = Some(bindings);
        self
    }

    /// What brings the site from `current` to this state, or why it cannot.
    pub fn plan(&self, current: &SiteFacts) -> Result<Vec<IisSiteInternalOperation>, String> {
        use IisSiteInternalOperation as Op;
        let site = || self.name.clone();
        if self.state == SiteState::Absent {
            return Ok(match current.exists {
                true => vec![Op::Remove(site())],
                false => Vec::new(),
            });
        }
        let mut operations = Vec::new();
        let fresh = !current.exists;
        if fresh {
            let (Some(path), Some(bindings)) = (&self.physical_path, &self.bindings) else {
                return Err(format!(
                    "site {} does not exist: creating it needs PhysicalPath and Bindings",
                    self.name
                ));
            };
            operations.push(Op::Create {
                site: site(),
                physical_path: path.clone(),
                bindings: bindings.clone(),
            });
        } else {
            if let Some(path) = &self.physical_path
                && !same_path(path, &current.physical_path)
            {
                operations.push(Op::SetPhysicalPath {
                    site: site(),
                    path: path.clone(),
                });
            }
            if let Some(bindings) = &self.bindings {
                let desired: BTreeSet<_> = bindings.iter().map(IisBinding::key).collect();
                let now: BTreeSet<_> = current
                    .bindings
                    .iter()
                    .map(|b| {
                        (
                            b.protocol.to_ascii_lowercase(),
                            b.binding_information.to_ascii_lowercase(),
                            if b.protocol.eq_ignore_ascii_case("https") {
                                b.ssl_flags & 1
                            } else {
                                0
                            },
                        )
                    })
                    .collect();
                if desired != now {
                    operations.push(Op::SetBindings {
                        site: site(),
                        bindings: bindings.clone(),
                    });
                }
            }
        }
        if let Some(pool) = &self.application_pool
            && (fresh || !pool.eq_ignore_ascii_case(&current.application_pool))
        {
            operations.push(Op::SetApplicationPool {
                site: site(),
                pool: pool.clone(),
            });
        }
        for binding in self.bindings.iter().flatten() {
            let Some(thumbprint) = &binding.certificate_thumbprint else {
                continue;
            };
            let bound = current.bindings.iter().any(|b| {
                b.protocol.eq_ignore_ascii_case(&binding.protocol)
                    && b.binding_information
                        .eq_ignore_ascii_case(&binding.information())
                    && b.certificate_hash.eq_ignore_ascii_case(thumbprint)
            });
            if bound {
                continue;
            }
            if !fresh && !current.module {
                return Err(format!(
                    "site {}: certificate bindings need the WebAdministration PowerShell module (Web-Scripting-Tools)",
                    self.name
                ));
            }
            operations.push(Op::BindCertificate {
                site: site(),
                binding: binding.information(),
                thumbprint: thumbprint.to_ascii_uppercase(),
                store: binding.store(),
                sni: binding.sni,
            });
        }
        let started = current.state.eq_ignore_ascii_case("Started");
        match self.state {
            SiteState::Started if fresh || !started => operations.push(Op::Start(site())),
            SiteState::Stopped if fresh || started => operations.push(Op::Stop(site())),
            SiteState::Started | SiteState::Stopped | SiteState::Present | SiteState::Absent => {}
        }
        Ok(operations)
    }

    fn read_script(&self) -> String {
        iis_script(&format!(
            r#"$n = {name}
if ($useModule) {{
  $s = Get-Item -LiteralPath ('IIS:\Sites\' + $n) -ErrorAction SilentlyContinue
  if ($null -eq $s) {{ '{{"exists":false}}'; exit 0 }}
  $o = [ordered]@{{
    exists = $true
    module = $true
    state = [string]$s.state
    physicalPath = [string]$s.physicalPath
    applicationPool = [string]$s.applicationPool
    bindings = @(Get-WebBinding -Name $n | ForEach-Object {{ [ordered]@{{
      protocol = [string]$_.protocol
      bindingInformation = [string]$_.bindingInformation
      sslFlags = [int]$_.sslFlags
      certificateHash = [string]$_.certificateHash
    }} }})
  }}
}} else {{
  $x = Read-Appcmd list site "/site.name:$n" '/config:*' /xml
  $a = if ($null -ne $x) {{ $x.appcmd.SITE }} else {{ $null }}
  if ($null -eq $a) {{ '{{"exists":false}}'; exit 0 }}
  $root = @($a.site.application) | Where-Object {{ $_.path -eq '/' }} | Select-Object -First 1
  $vdir = @($root.virtualDirectory) | Where-Object {{ $_.path -eq '/' }} | Select-Object -First 1
  $o = [ordered]@{{
    exists = $true
    module = $false
    state = [string]$a.state
    physicalPath = [string]$vdir.physicalPath
    applicationPool = [string]$root.applicationPool
    bindings = @(@($a.site.bindings.binding) | Where-Object {{ $null -ne $_ }} | ForEach-Object {{ [ordered]@{{
      protocol = [string]$_.protocol
      bindingInformation = [string]$_.bindingInformation
      sslFlags = if ($_.sslFlags) {{ [int]$_.sslFlags }} else {{ 0 }}
      certificateHash = ''
    }} }})
  }}
}}
$o | ConvertTo-Json -Compress -Depth 4"#,
            name = quote(&self.name)
        ))
    }
}

impl Timeout for IisSiteDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(60)
    }
}

impl RetryDelay for IisSiteDesiredState {}

impl Check for IisSiteDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        let refuse = |why: String| {
            Err(RegentError::IncoherentDesiredState(format!(
                "IIS site {}: {why}",
                self.name
            )))
        };
        if self.name.trim().is_empty() {
            return refuse("Name is empty".to_string());
        }
        let mut seen = BTreeSet::new();
        for binding in self.bindings.iter().flatten() {
            let https = binding.protocol.eq_ignore_ascii_case("https");
            if !https && !binding.protocol.eq_ignore_ascii_case("http") {
                return refuse(format!(
                    "binding protocol {} (http or https)",
                    binding.protocol
                ));
            }
            if binding.port == 0 {
                return refuse(format!("binding {}: port 0", binding.information()));
            }
            if !https && (binding.sni || binding.certificate_thumbprint.is_some()) {
                return refuse(format!(
                    "binding {}: Sni and certificates are for https",
                    binding.information()
                ));
            }
            if binding.sni && binding.host_name.is_empty() {
                return refuse(format!(
                    "binding {}: Sni needs a HostName",
                    binding.information()
                ));
            }
            if let Some(thumbprint) = &binding.certificate_thumbprint
                && (thumbprint.len() != 40 || !thumbprint.chars().all(|c| c.is_ascii_hexdigit()))
            {
                return refuse(format!(
                    "binding {}: CertificateThumbprint is 40 hexadecimal digits",
                    binding.information()
                ));
            }
            if !seen.insert(binding.key()) {
                return refuse(format!("binding {} given twice", binding.information()));
            }
        }
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for IisSiteDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _become: &Become,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        self.check()?;
        if let Some(facts) = host_facts {
            self.check_host_compatibility(facts)?;
        }
        let read = powershell(transport, &self.read_script()).await?;
        let current: SiteFacts = json_of(&read, &format!("reading site {}", self.name))?;
        let operations = match self.plan(&current) {
            Ok(operations) => operations,
            Err(why) => return Ok(AttributeComplianceAssessment::NonCompliantFatal(why)),
        };
        if operations.is_empty() {
            return Ok(AttributeComplianceAssessment::Compliant);
        }
        Ok(AttributeComplianceAssessment::NonCompliant(
            RemediationsList::from(
                operations
                    .into_iter()
                    .map(|operation| Remediation::IisSite(IisSiteOperation::new(operation)))
                    .collect(),
            )?,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum IisSiteInternalOperation {
    Create {
        site: String,
        physical_path: String,
        bindings: Vec<IisBinding>,
    },
    Remove(String),
    Start(String),
    Stop(String),
    SetPhysicalPath {
        site: String,
        path: String,
    },
    SetApplicationPool {
        site: String,
        pool: String,
    },
    SetBindings {
        site: String,
        bindings: Vec<IisBinding>,
    },
    BindCertificate {
        site: String,
        /// The https binding's `bindingInformation`.
        binding: String,
        thumbprint: String,
        store: String,
        sni: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IisSiteOperation {
    pub operation: IisSiteInternalOperation,
}

/// `@(@{ protocol = …; bindingInformation = …; sslFlags = … }, …)` and
/// appcmd's `http/*:80:host,…`.
fn bindings_script(bindings: &[IisBinding]) -> String {
    let module = bindings
        .iter()
        .map(|b| {
            format!(
                "@{{ protocol = {}; bindingInformation = {}; sslFlags = {} }}",
                quote(&b.protocol.to_ascii_lowercase()),
                quote(&b.information()),
                b.ssl_flags()
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let appcmd = bindings
        .iter()
        .map(|b| format!("{}/{}", b.protocol.to_ascii_lowercase(), b.information()))
        .collect::<Vec<_>>()
        .join(",");
    let flags = bindings
        .iter()
        .filter(|b| b.sni)
        .map(|b| {
            format!(
                "  Invoke-Appcmd set site \"/site.name:$n\" {} | Out-Null\n",
                quote(&format!(
                    "/bindings.[protocol='{}',bindingInformation='{}'].sslFlags:1",
                    b.protocol.to_ascii_lowercase(),
                    b.information()
                ))
            )
        })
        .collect::<String>();
    format!(
        "$bindings = @({module})\n$appcmdBindings = {}\nfunction Set-SniFlags {{\n{flags}}}\n",
        quote(&appcmd)
    )
}

impl IisSiteOperation {
    pub fn new(operation: IisSiteInternalOperation) -> Self {
        Self { operation }
    }

    pub fn display(&self) -> String {
        use IisSiteInternalOperation as Op;
        let list = |bindings: &[IisBinding]| {
            bindings
                .iter()
                .map(|b| format!("{}/{}", b.protocol, b.information()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match &self.operation {
            Op::Create {
                site,
                physical_path,
                bindings,
            } => format!(
                "Create IIS site {site} in {physical_path} with bindings [{}]",
                list(bindings)
            ),
            Op::Remove(site) => format!("Remove IIS site {site}"),
            Op::Start(site) => format!("Start IIS site {site}"),
            Op::Stop(site) => format!("Stop IIS site {site}"),
            Op::SetPhysicalPath { site, path } => {
                format!("Set the physical path of IIS site {site} to {path}")
            }
            Op::SetApplicationPool { site, pool } => {
                format!("Run IIS site {site} in application pool {pool}")
            }
            Op::SetBindings { site, bindings } => {
                format!(
                    "Set the bindings of IIS site {site} to [{}]",
                    list(bindings)
                )
            }
            Op::BindCertificate {
                site,
                binding,
                thumbprint,
                store,
                sni: _,
            } => format!(
                "Bind certificate {thumbprint} (LocalMachine\\{store}) to https/{binding} of IIS site {site}"
            ),
        }
    }

    /// The PowerShell script doing it (module, else appcmd).
    pub fn script(&self) -> String {
        use IisSiteInternalOperation as Op;
        let (site, body) = match &self.operation {
            Op::Create {
                site,
                physical_path,
                bindings,
            } => (
                site,
                format!(
                    r#"{bindings}$path = {path}
if ($useModule) {{
  New-Item -Path ('IIS:\Sites\' + $n) -bindings $bindings -physicalPath $path | Out-Null
}} else {{
  Invoke-Appcmd add site "/name:$n" "/bindings:$appcmdBindings" "/physicalPath:$path" | Out-Null
  Set-SniFlags
}}"#,
                    bindings = bindings_script(bindings),
                    path = quote(physical_path)
                ),
            ),
            Op::Remove(site) => (
                site,
                r#"if ($useModule) { Remove-Website -Name $n } else { Invoke-Appcmd delete site "/site.name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::Start(site) => (
                site,
                r#"if ($useModule) { Start-Website -Name $n } else { Invoke-Appcmd start site "/site.name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::Stop(site) => (
                site,
                r#"if ($useModule) { Stop-Website -Name $n } else { Invoke-Appcmd stop site "/site.name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::SetPhysicalPath { site, path } => (
                site,
                format!(
                    r#"$path = {path}
if ($useModule) {{
  Set-ItemProperty -LiteralPath ('IIS:\Sites\' + $n) -Name physicalPath -Value $path
}} else {{
  Invoke-Appcmd set vdir "/vdir.name:$n/" "/physicalPath:$path" | Out-Null
}}"#,
                    path = quote(path)
                ),
            ),
            Op::SetApplicationPool { site, pool } => (
                site,
                format!(
                    r#"$pool = {pool}
if ($useModule) {{
  Set-ItemProperty -LiteralPath ('IIS:\Sites\' + $n) -Name applicationPool -Value $pool
}} else {{
  Invoke-Appcmd set app "/app.name:$n/" "/applicationPool:$pool" | Out-Null
}}"#,
                    pool = quote(pool)
                ),
            ),
            Op::SetBindings { site, bindings } => (
                site,
                format!(
                    r#"{bindings}if ($useModule) {{
  Set-ItemProperty -LiteralPath ('IIS:\Sites\' + $n) -Name bindings -Value $bindings
}} else {{
  Invoke-Appcmd set site "/site.name:$n" "/bindings:$appcmdBindings" | Out-Null
  Set-SniFlags
}}"#,
                    bindings = bindings_script(bindings)
                ),
            ),
            Op::BindCertificate {
                site,
                binding,
                thumbprint,
                store,
                sni,
            } => (
                site,
                format!(
                    r#"if (-not $useModule) {{ throw 'certificate bindings need the WebAdministration PowerShell module (Web-Scripting-Tools)' }}
$info = {binding}
$b = Get-WebBinding -Name $n -Protocol https | Where-Object {{ $_.bindingInformation -eq $info }} | Select-Object -First 1
if ($null -eq $b) {{ throw "site $n has no https binding $info" }}
$b.AddSslCertificate({thumbprint}, {store})
{sni}"#,
                    binding = quote(binding),
                    thumbprint = quote(thumbprint),
                    store = quote(store),
                    sni = if *sni {
                        "Set-WebConfigurationProperty -PSPath 'IIS:\\' -Filter \"system.applicationHost/sites/site[@name='$n']/bindings/binding[@protocol='https' and @bindingInformation='$info']\" -Name sslFlags -Value 1"
                    } else {
                        ""
                    }
                ),
            ),
        };
        iis_script(&format!("$n = {}\n{body}", quote(site)))
    }
}

impl Check for IisSiteOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for IisSiteOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        check_windows(host_facts, WHAT)?;
        Ok(outcome(powershell(transport, &self.script()).await))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use IisSiteInternalOperation as Op;

    const THUMB: &str = "3F2A9C0D5E6B7A8F9C0D1E2F3A4B5C6D7E8F9A0B";

    fn desired() -> IisSiteDesiredState {
        IisSiteDesiredState::started("MyApp")
            .with_physical_path("D:\\sites\\myapp")
            .with_application_pool("MyAppPool")
            .with_bindings(vec![
                IisBinding::http(80, "myapp.example.com"),
                IisBinding::https(443, "myapp.example.com", THUMB),
            ])
    }

    fn current() -> SiteFacts {
        SiteFacts {
            exists: true,
            state: "Started".into(),
            physical_path: "d:\\sites\\myapp\\".into(),
            application_pool: "MyAppPool".into(),
            bindings: vec![
                BindingFacts {
                    protocol: "http".into(),
                    binding_information: "*:80:myapp.example.com".into(),
                    ssl_flags: 0,
                    certificate_hash: String::new(),
                },
                BindingFacts {
                    protocol: "https".into(),
                    binding_information: "*:443:myapp.example.com".into(),
                    ssl_flags: 1,
                    certificate_hash: THUMB.to_ascii_lowercase(),
                },
            ],
            module: true,
        }
    }

    #[test]
    fn yaml_form() {
        let site: IisSiteDesiredState = yaml_serde::from_str(&format!(
            "Name: MyApp\nState: Started\nPhysicalPath: 'D:\\sites\\myapp'\nApplicationPool: MyAppPool\nBindings:\n  - {{ Protocol: http, Port: 80, HostName: myapp.example.com }}\n  - {{ Protocol: https, Port: 443, HostName: myapp.example.com, Sni: true, CertificateThumbprint: {THUMB} }}\n"
        ))
        .unwrap();
        assert_eq!(site, desired());
        assert!(site.check().is_ok());
        let again: IisSiteDesiredState =
            yaml_serde::from_str(&yaml_serde::to_string(&site).unwrap()).unwrap();
        assert_eq!(again, site);
    }

    #[test]
    fn checks() {
        let with = |binding: IisBinding| {
            IisSiteDesiredState::started("s")
                .with_bindings(vec![binding])
                .check()
        };
        assert!(with(IisBinding::http(80, "")).is_ok());
        assert!(with(IisBinding::http(0, "")).is_err());
        assert!(
            with(IisBinding {
                protocol: "ftp".into(),
                ..IisBinding::http(21, "")
            })
            .is_err()
        );
        assert!(with(IisBinding::https(443, "h", "not-a-thumbprint")).is_err());
        assert!(
            with(IisBinding {
                sni: true,
                ..IisBinding::https(443, "", THUMB)
            })
            .is_err()
        );
        assert!(
            IisSiteDesiredState::started("s")
                .with_bindings(vec![IisBinding::http(80, ""), IisBinding::http(80, "")])
                .check()
                .is_err()
        );
    }

    #[test]
    fn plans() {
        assert_eq!(desired().plan(&current()), Ok(Vec::new()));
        let drifted = SiteFacts {
            state: "Stopped".into(),
            physical_path: "C:\\inetpub\\wwwroot".into(),
            application_pool: "DefaultAppPool".into(),
            bindings: vec![current().bindings[0].clone()],
            ..current()
        };
        let plan = desired().plan(&drifted).unwrap();
        assert!(matches!(plan[0], Op::SetPhysicalPath { site: _, path: _ }));
        assert!(matches!(
            plan[1],
            Op::SetBindings {
                site: _,
                bindings: _
            }
        ));
        assert!(matches!(
            plan[2],
            Op::SetApplicationPool { site: _, pool: _ }
        ));
        assert!(matches!(
            plan[3],
            Op::BindCertificate {
                site: _,
                binding: _,
                thumbprint: _,
                store: _,
                sni: true
            }
        ));
        assert_eq!(plan[4], Op::Start("MyApp".into()));
        assert_eq!(plan.len(), 5);
        let fresh = desired().plan(&SiteFacts::default()).unwrap();
        assert!(matches!(
            fresh[0],
            Op::Create {
                site: _,
                physical_path: _,
                bindings: _
            }
        ));
        assert_eq!(fresh.len(), 4);
        assert!(
            IisSiteDesiredState::started("MyApp")
                .plan(&SiteFacts::default())
                .is_err()
        );
        let by_appcmd = SiteFacts {
            module: false,
            bindings: vec![
                current().bindings[0].clone(),
                BindingFacts {
                    certificate_hash: String::new(),
                    ..current().bindings[1].clone()
                },
            ],
            ..current()
        };
        assert!(desired().plan(&by_appcmd).is_err());
        assert_eq!(
            IisSiteDesiredState::new("MyApp", SiteState::Absent).plan(&current()),
            Ok(vec![Op::Remove("MyApp".into())])
        );
    }

    #[test]
    fn facts() {
        let one: SiteFacts = serde_json::from_str(
            r#"{"exists":true,"module":false,"state":"Started","physicalPath":"C:\\inetpub","applicationPool":"DefaultAppPool","bindings":{"protocol":"http","bindingInformation":"*:80:","sslFlags":0,"certificateHash":""}}"#,
        )
        .unwrap();
        assert_eq!(one.bindings.len(), 1);
    }

    #[test]
    fn scripts() {
        let script = IisSiteOperation::new(Op::SetBindings {
            site: "MyApp".into(),
            bindings: desired().bindings.unwrap(),
        })
        .script();
        assert!(script.contains("bindingInformation = '*:443:myapp.example.com'; sslFlags = 1"));
        assert!(script.contains(
            "$appcmdBindings = 'http/*:80:myapp.example.com,https/*:443:myapp.example.com'"
        ));
        assert!(script.contains("sslFlags:1"));
        let certificate = IisSiteOperation::new(Op::BindCertificate {
            site: "MyApp".into(),
            binding: "*:443:myapp.example.com".into(),
            thumbprint: THUMB.into(),
            store: "My".into(),
            sni: false,
        })
        .script();
        assert!(certificate.contains(&format!("AddSslCertificate('{THUMB}', 'My')")));
        assert!(!certificate.contains("Set-WebConfigurationProperty"));
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__windows__iis_site.rs"]
mod proto_conv;
