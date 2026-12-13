use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Canonical lockfile-derived package/version/URL allowlist for `RegistryMode::Lockfile`.
///
/// Zero external crate dependencies: parses all major ecosystem lockfiles using `serde_json`
/// and lightweight line/section parsers so `cargo test --offline` works without extra crates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockfileAllowlist {
    /// Map of `(canonical_eco, normalized_pkg_name)` -> set of allowed exact versions (normalized).
    versions: BTreeMap<(String, String), BTreeSet<String>>,
    /// Map of `canonical_eco` -> set of normalized package names present in lockfiles.
    packages_by_eco: BTreeMap<String, BTreeSet<String>>,
    /// Canonical HTTPS git repo URLs referenced in lockfiles (e.g. `https://github.com/org/repo`).
    git_repos: BTreeSet<String>,
    /// Exact resolved tarball/wheel URLs explicitly recorded in lockfiles (normalized without fragment).
    exact_urls: BTreeSet<String>,
    /// Lockfile relative/file paths that contributed entries.
    loaded_files: Vec<String>,
}

impl LockfileAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans `root` up to depth 3 for known lockfiles, skipping heavy build/vendor directories.
    pub fn from_workspace_root(root: &Path) -> Self {
        let mut out = Self::new();
        if !root.is_dir() {
            return out;
        }
        out.scan_dir(root, 0, 3);
        out
    }

    fn scan_dir(&mut self, dir: &Path, depth: usize, max_depth: usize) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if should_skip_scan_dir(name) {
                continue;
            }
            let Ok(sym_meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() {
                continue;
            }
            if sym_meta.is_dir() {
                if depth < max_depth {
                    subdirs.push(path);
                }
            } else if sym_meta.is_file() && is_known_lockfile_name(name) {
                files.push(path);
            }
        }
        files.sort();
        subdirs.sort();
        for path in files {
            // Skip oversized synthetic/corrupted lockfiles (> 16 MiB).
            if let Ok(meta) = std::fs::metadata(&path) {
                if meta.len() > 16 * 1024 * 1024 {
                    continue;
                }
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                self.parse_file(&path, &content);
            }
        }
        for sub in subdirs {
            self.scan_dir(&sub, depth + 1, max_depth);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.versions.is_empty() && self.git_repos.is_empty() && self.exact_urls.is_empty()
    }

    pub fn package_count(&self) -> usize {
        self.versions.len()
    }

    pub fn version_count(&self) -> usize {
        self.versions.values().map(|s| s.len()).sum()
    }

    pub fn loaded_files(&self) -> &[String] {
        &self.loaded_files
    }

    pub fn has_ecosystem(&self, eco: &str) -> bool {
        let eco = canonical_ecosystem(eco);
        if eco == "git" {
            return !self.git_repos.is_empty();
        }
        self.packages_by_eco
            .get(&eco)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    }

    pub fn add_package(&mut self, eco: &str, name: &str, version: &str) {
        let eco_canon = canonical_ecosystem(eco);
        let name_norm = normalize_pkg_name(&eco_canon, name);
        let ver_norm = normalize_version(&eco_canon, version);
        if name_norm.is_empty() {
            return;
        }
        self.packages_by_eco
            .entry(eco_canon.clone())
            .or_default()
            .insert(name_norm.clone());
        let entry = self.versions.entry((eco_canon, name_norm)).or_default();
        if !ver_norm.is_empty() {
            entry.insert(ver_norm);
        }
    }

    pub fn add_git_repo(&mut self, url: &str) {
        if let Some(norm) = normalize_git_repo_url(url) {
            self.git_repos.insert(norm);
        }
    }

    pub fn add_exact_url(&mut self, url: &str) {
        if let Some(norm) = normalize_artifact_url(url) {
            self.exact_urls.insert(norm);
        }
    }

    pub fn is_package_allowed(&self, eco: &str, name: &str) -> bool {
        let eco_canon = canonical_ecosystem(eco);
        let name_norm = normalize_pkg_name(&eco_canon, name);
        if name_norm.is_empty() {
            return false;
        }
        self.packages_by_eco
            .get(&eco_canon)
            .map(|set| set.contains(&name_norm))
            .unwrap_or(false)
    }

    pub fn is_version_allowed(&self, eco: &str, name: &str, version: &str) -> bool {
        let eco_canon = canonical_ecosystem(eco);
        let name_norm = normalize_pkg_name(&eco_canon, name);
        let ver_norm = normalize_version(&eco_canon, version);
        if name_norm.is_empty() || ver_norm.is_empty() {
            return false;
        }
        self.versions
            .get(&(eco_canon, name_norm))
            .map(|vers| vers.contains(&ver_norm))
            .unwrap_or(false)
    }

    pub fn is_url_allowed(&self, url: &str) -> bool {
        let Some(norm) = normalize_artifact_url(url) else {
            return false;
        };
        self.exact_urls.contains(&norm)
    }

    pub fn is_git_repo_allowed(&self, url: &str) -> bool {
        let Some(norm) = normalize_git_repo_url(url) else {
            return false;
        };
        self.git_repos.contains(&norm)
    }

    /// Parses a single lockfile by filename and merges discovered packages into `self`.
    pub fn parse_file(&mut self, path: &Path, content: &str) {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        let lower = name.to_ascii_lowercase();
        let before = (self.version_count(), self.git_repos.len(), self.exact_urls.len());
        match lower.as_str() {
            "cargo.lock" => self.parse_cargo_like_toml("cargo", content),
            "scarb.lock" => self.parse_cargo_like_toml("scarb", content),
            "package-lock.json" | "npm-shrinkwrap.json" => self.parse_package_lock_json(content),
            "pnpm-lock.yaml" => self.parse_pnpm_lock_yaml(content),
            "yarn.lock" => self.parse_yarn_lock(content),
            "bun.lock" => self.parse_bun_lock(content),
            "uv.lock" => self.parse_uv_lock(content),
            "poetry.lock" => self.parse_poetry_lock(content),
            "go.sum" => self.parse_go_sum(content),
            "go.mod" => self.parse_go_mod(content),
            "pubspec.lock" => self.parse_pubspec_lock(content),
            "gemfile.lock" => self.parse_gemfile_lock(content),
            "composer.lock" => self.parse_composer_lock(content),
            "packages.lock.json" => self.parse_nuget_packages_lock(content),
            "package.resolved" => self.parse_swift_package_resolved(content),
            _ if lower == "requirements.txt"
                || (lower.starts_with("requirements") && lower.ends_with(".txt")) =>
            {
                self.parse_requirements_txt(content);
            }
            _ => {}
        }
        let after = (self.version_count(), self.git_repos.len(), self.exact_urls.len());
        if after != before || !content.trim().is_empty() {
            self.loaded_files.push(path.display().to_string());
        }
    }

    fn parse_cargo_like_toml(&mut self, eco: &str, content: &str) {
        let mut cur_name: Option<String> = None;
        let mut cur_ver: Option<String> = None;
        let mut cur_source: Option<String> = None;

        let flush = |this: &mut Self,
                     name: &mut Option<String>,
                     ver: &mut Option<String>,
                     source: &mut Option<String>| {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                this.add_package(eco, &n, &v);
            } else {
                *name = None;
                *ver = None;
            }
            if let Some(src) = source.take() {
                if let Some(git) = src.strip_prefix("git+") {
                    this.add_git_repo(git);
                }
            }
        };

        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[package]]" {
                flush(self, &mut cur_name, &mut cur_ver, &mut cur_source);
                continue;
            }
            if line.starts_with('[') {
                // Other section ends current [[package]] record unless inline array/table key
                flush(self, &mut cur_name, &mut cur_ver, &mut cur_source);
                continue;
            }
            if let Some((k, v)) = parse_toml_kv(line) {
                match k {
                    "name" => cur_name = Some(v),
                    "version" => cur_ver = Some(v),
                    "source" => cur_source = Some(v),
                    _ => {}
                }
            }
        }
        flush(self, &mut cur_name, &mut cur_ver, &mut cur_source);
    }

    fn parse_package_lock_json(&mut self, content: &str) {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return;
        };
        if let Some(packages) = root.get("packages").and_then(|v| v.as_object()) {
            for (key, meta) in packages {
                let pkg_name = strip_node_modules_prefix(key);
                if pkg_name.is_empty() {
                    continue;
                }
                if let Some(ver) = meta.get("version").and_then(|v| v.as_str()) {
                    self.add_package("npm", pkg_name, ver);
                }
                if let Some(resolved) = meta.get("resolved").and_then(|v| v.as_str()) {
                    if resolved.starts_with("git+") || resolved.ends_with(".git") {
                        self.add_git_repo(resolved.strip_prefix("git+").unwrap_or(resolved));
                    } else {
                        self.add_exact_url(resolved);
                    }
                }
            }
        }
        if let Some(deps) = root.get("dependencies").and_then(|v| v.as_object()) {
            self.parse_npm_v1_deps(deps);
        }
    }

    fn parse_npm_v1_deps(&mut self, deps: &serde_json::Map<String, Value>) {
        for (pkg_name, meta) in deps {
            if let Some(ver) = meta.get("version").and_then(|v| v.as_str()) {
                if !ver.contains("://") && !ver.starts_with("file:") {
                    self.add_package("npm", pkg_name, ver);
                }
            }
            if let Some(resolved) = meta.get("resolved").and_then(|v| v.as_str()) {
                self.add_exact_url(resolved);
            }
            if let Some(nested) = meta.get("dependencies").and_then(|v| v.as_object()) {
                self.parse_npm_v1_deps(nested);
            }
        }
    }

    fn parse_pnpm_lock_yaml(&mut self, content: &str) {
        enum Section {
            Other,
            Packages,
            Snapshots,
        }
        let mut section = Section::Other;
        for raw in content.lines() {
            let trimmed_end = raw.trim_end();
            let trimmed = trimmed_end.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            if indent == 0 && trimmed.ends_with(':') {
                let head = trimmed.trim_end_matches(':');
                section = match head {
                    "packages" => Section::Packages,
                    "snapshots" => Section::Snapshots,
                    _ => Section::Other,
                };
                continue;
            }
            if indent == 0 {
                section = Section::Other;
                continue;
            }
            match section {
                Section::Packages | Section::Snapshots if indent == 2 => {
                    if let Some(key) = trimmed.strip_suffix(':') {
                        let key = unquote(key.trim()).trim_start_matches('/');
                        // Strip peer dependency suffix e.g. `foo@1.2.3(react@18.0.0)`
                        let core = key.split('(').next().unwrap_or(key);
                        // Also handle legacy `/pkg/1.2.3` in older pnpm lockfiles
                        if let Some((name, ver)) = split_name_at_last_at(core) {
                            if !ver.is_empty() {
                                self.add_package("npm", name, ver);
                            }
                        } else if let Some((name, ver)) = split_pnpm_slash_format(core) {
                            self.add_package("npm", name, ver);
                        }
                    }
                }
                Section::Packages if indent >= 4 => {
                    if let Some(tarball) = trimmed.strip_prefix("tarball:") {
                        let url = unquote(tarball.trim());
                        self.add_exact_url(url);
                    }
                }
                _ => {}
            }
        }
    }

    fn parse_yarn_lock(&mut self, content: &str) {
        let mut header_names: Vec<String> = Vec::new();
        let mut cur_version: Option<String> = None;

        let flush = |this: &mut Self, names: &mut Vec<String>, ver: &mut Option<String>| {
            if let Some(v) = ver.take() {
                for n in names.drain(..) {
                    this.add_package("npm", &n, &v);
                }
            } else {
                names.clear();
            }
        };

        for raw in content.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            if indent == 0 {
                flush(self, &mut header_names, &mut cur_version);
                if trimmed == "__metadata:" {
                    continue;
                }
                if let Some(spec_list) = trimmed.strip_suffix(':') {
                    for part in split_csv_respecting_quotes(spec_list) {
                        let clean = unquote(part.trim());
                        if let Some(pkg) = extract_yarn_descriptor_name(clean) {
                            if !header_names.iter().any(|p| p == pkg) {
                                header_names.push(pkg.to_string());
                            }
                        }
                    }
                }
                continue;
            }
            // Indented line inside entry (supports Yarn v1 `version "1.2.3"` & Berry `version: 1.2.3`)
            if let Some(rest) = trimmed.strip_prefix("version:") {
                let v = unquote(rest.trim());
                if !v.is_empty() {
                    cur_version = Some(v.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("version ") {
                let v = unquote(rest.trim());
                if !v.is_empty() {
                    cur_version = Some(v.to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix("resolved:") {
                let u = unquote(rest.trim());
                self.add_exact_url(u);
            } else if let Some(rest) = trimmed.strip_prefix("resolved ") {
                let u = unquote(rest.trim());
                self.add_exact_url(u);
            }
        }
        flush(self, &mut header_names, &mut cur_version);
    }

    fn parse_bun_lock(&mut self, content: &str) {
        let stripped = strip_jsonc_comments_and_trailing_commas(content);
        let Ok(root) = serde_json::from_str::<Value>(&stripped) else {
            return;
        };
        let Some(packages) = root.get("packages").and_then(|v| v.as_object()) else {
            return;
        };
        for (key, val) in packages {
            let arr = val.as_array();
            if let Some(first_str) = arr.and_then(|a| a.first()).and_then(|v| v.as_str()) {
                if let Some((name, ver)) = split_name_at_last_at(first_str) {
                    self.add_package("npm", name, ver);
                    continue;
                }
            }
            if let Some((name, ver)) = split_name_at_last_at(key) {
                self.add_package("npm", name, ver);
            } else if !key.is_empty() {
                // Workspace entry without explicit version
                self.add_package("npm", key, "");
            }
        }
    }

    fn parse_uv_lock(&mut self, content: &str) {
        let mut cur_name: Option<String> = None;
        let mut cur_ver: Option<String> = None;

        let flush = |this: &mut Self, name: &mut Option<String>, ver: &mut Option<String>| {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                this.add_package("pypi", &n, &v);
            } else {
                *name = None;
                *ver = None;
            }
        };

        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[package]]" {
                flush(self, &mut cur_name, &mut cur_ver);
                continue;
            }
            if line.starts_with('[') && !line.starts_with("[[package.") && !line.starts_with("[package.") {
                flush(self, &mut cur_name, &mut cur_ver);
                continue;
            }
            if let Some((k, v)) = parse_toml_kv(line) {
                match k {
                    "name" => cur_name = Some(v),
                    "version" => cur_ver = Some(v),
                    "git" => self.add_git_repo(&v),
                    "url" => self.add_exact_url(&v),
                    _ => {}
                }
            }
            // Extract any inline `url = "https://..."` inside `sdist = { ... }` / `wheels = [ { ... } ]`
            for url in extract_quoted_urls(line) {
                if url.starts_with("git+") {
                    self.add_git_repo(url.strip_prefix("git+").unwrap_or(&url));
                } else {
                    self.add_exact_url(&url);
                }
            }
        }
        flush(self, &mut cur_name, &mut cur_ver);
    }

    fn parse_poetry_lock(&mut self, content: &str) {
        let mut cur_name: Option<String> = None;
        let mut cur_ver: Option<String> = None;

        let flush = |this: &mut Self, name: &mut Option<String>, ver: &mut Option<String>| {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                this.add_package("pypi", &n, &v);
            } else {
                *name = None;
                *ver = None;
            }
        };

        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[package]]" {
                flush(self, &mut cur_name, &mut cur_ver);
                continue;
            }
            if line.starts_with('[') && !line.starts_with("[package.") && !line.starts_with("[[package.") {
                flush(self, &mut cur_name, &mut cur_ver);
                continue;
            }
            if let Some((k, v)) = parse_toml_kv(line) {
                match k {
                    "name" => cur_name = Some(v),
                    "version" => cur_ver = Some(v),
                    "url" => self.add_git_repo(&v),
                    _ => {}
                }
            }
        }
        flush(self, &mut cur_name, &mut cur_ver);
    }

    fn parse_requirements_txt(&mut self, content: &str) {
        // Join backslash line continuations cleanly
        let mut joined = String::new();
        for raw in content.lines() {
            let trimmed = raw.trim_end();
            if let Some(prefix) = trimmed.strip_suffix('\\') {
                joined.push_str(prefix);
                joined.push(' ');
            } else {
                joined.push_str(trimmed);
                joined.push('\n');
            }
        }

        for raw in joined.lines() {
            let before_comment = raw.split('#').next().unwrap_or("").trim();
            if before_comment.is_empty()
                || before_comment.starts_with('-')
                || before_comment.starts_with("--")
            {
                continue;
            }
            // Strip environment marker (`; ...`) and trailing `--hash=...` flags
            let no_marker = before_comment.split(';').next().unwrap_or("").trim();
            let req_spec = no_marker.split_whitespace().next().unwrap_or("").trim();
            if req_spec.is_empty() {
                continue;
            }
            if let Some((name_part, ver_part)) = req_spec
                .split_once("===")
                .or_else(|| req_spec.split_once("=="))
            {
                let name_only = name_part.split('[').next().unwrap_or(name_part).trim();
                let ver_only = ver_part.trim();
                if !name_only.is_empty() && !ver_only.is_empty() && !ver_only.contains('*') {
                    self.add_package("pypi", name_only, ver_only);
                }
            } else if let Some((_name, url)) = req_spec.split_once('@') {
                let url = url.trim();
                if url.starts_with("git+") {
                    self.add_git_repo(url.strip_prefix("git+").unwrap_or(url));
                } else if url.starts_with("https://") || url.starts_with("http://") {
                    self.add_exact_url(url);
                }
            }
        }
    }

    fn parse_go_sum(&mut self, content: &str) {
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(module) = parts.next() else {
                continue;
            };
            let Some(ver_raw) = parts.next() else {
                continue;
            };
            let ver = ver_raw.strip_suffix("/go.mod").unwrap_or(ver_raw);
            self.add_package("go", module, ver);
        }
    }

    fn parse_go_mod(&mut self, content: &str) {
        let mut in_block = false;
        let mut in_replace = false;
        for raw in content.lines() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line == ")" {
                in_block = false;
                in_replace = false;
                continue;
            }
            if line.starts_with("require (") || line == "require(" {
                in_block = true;
                in_replace = false;
                continue;
            }
            if line.starts_with("replace (") || line == "replace(" {
                in_block = true;
                in_replace = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("require ") {
                Self::parse_go_mod_req_line(self, rest.trim());
                continue;
            }
            if let Some(rest) = line.strip_prefix("replace ") {
                Self::parse_go_mod_replace_line(self, rest.trim());
                continue;
            }
            if in_block {
                if in_replace {
                    Self::parse_go_mod_replace_line(self, line);
                } else {
                    Self::parse_go_mod_req_line(self, line);
                }
            }
        }
    }

    fn parse_go_mod_req_line(&mut self, line: &str) {
        let mut parts = line.split_whitespace();
        let (Some(mod_path), Some(ver)) = (parts.next(), parts.next()) else {
            return;
        };
        self.add_package("go", mod_path, ver);
    }

    fn parse_go_mod_replace_line(&mut self, line: &str) {
        if let Some((_lhs, rhs)) = line.split_once("=>") {
            let mut parts = rhs.split_whitespace();
            if let (Some(target), Some(ver)) = (parts.next(), parts.next()) {
                if !target.starts_with('.') && !target.starts_with('/') {
                    self.add_package("go", target, ver);
                }
            }
        }
    }

    fn parse_pubspec_lock(&mut self, content: &str) {
        let mut in_packages = false;
        let mut cur_pkg: Option<String> = None;
        let mut cur_source: Option<String> = None;
        let mut cur_ver: Option<String> = None;

        let flush = |this: &mut Self,
                     pkg: &mut Option<String>,
                     ver: &mut Option<String>,
                     src: &mut Option<String>| {
            if let (Some(p), Some(v)) = (pkg.take(), ver.take()) {
                let is_git = src.as_deref() == Some("git");
                if !is_git {
                    this.add_package("pub", &p, &v);
                }
            } else {
                *pkg = None;
                *ver = None;
            }
            *src = None;
        };

        for raw in content.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            if indent == 0 {
                flush(self, &mut cur_pkg, &mut cur_ver, &mut cur_source);
                in_packages = trimmed == "packages:";
                continue;
            }
            if !in_packages {
                continue;
            }
            if indent == 2 {
                flush(self, &mut cur_pkg, &mut cur_ver, &mut cur_source);
                if let Some(name) = trimmed.strip_suffix(':') {
                    cur_pkg = Some(unquote(name.trim()).to_string());
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("version:") {
                cur_ver = Some(unquote(rest.trim()).to_string());
            } else if let Some(rest) = trimmed.strip_prefix("source:") {
                cur_source = Some(unquote(rest.trim()).to_string());
            } else if let Some(rest) = trimmed.strip_prefix("url:") {
                if cur_source.as_deref() == Some("git") {
                    self.add_git_repo(unquote(rest.trim()));
                }
            }
        }
        flush(self, &mut cur_pkg, &mut cur_ver, &mut cur_source);
    }

    fn parse_gemfile_lock(&mut self, content: &str) {
        enum Section {
            Other,
            Gem,
            Git,
        }
        let mut section = Section::Other;
        let mut in_specs = false;

        for raw in content.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                in_specs = false;
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            if indent == 0 {
                in_specs = false;
                section = match trimmed {
                    "GEM" => Section::Gem,
                    "GIT" => Section::Git,
                    _ => Section::Other,
                };
                continue;
            }
            match section {
                Section::Gem => {
                    if indent == 2 && trimmed == "specs:" {
                        in_specs = true;
                        continue;
                    }
                    if in_specs && indent == 4 {
                        // Format: `gem_name (1.2.3)` or `gem_name (1.2.3-x86_64-linux)`
                        if let Some((name, ver_paren)) = trimmed.split_once(" (") {
                            if let Some(ver) = ver_paren.strip_suffix(')') {
                                self.add_package("rubygems", name.trim(), ver.trim());
                            }
                        }
                    }
                }
                Section::Git => {
                    if let Some(remote) = trimmed.strip_prefix("remote:") {
                        self.add_git_repo(remote.trim());
                    }
                }
                Section::Other => {}
            }
        }
    }

    fn parse_composer_lock(&mut self, content: &str) {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return;
        };
        for key in ["packages", "packages-dev"] {
            if let Some(arr) = root.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    if let (Some(name), Some(ver)) = (
                        item.get("name").and_then(|v| v.as_str()),
                        item.get("version").and_then(|v| v.as_str()),
                    ) {
                        self.add_package("composer", name, ver);
                    }
                    if let Some(url) = item
                        .get("dist")
                        .and_then(|d| d.get("url"))
                        .and_then(|v| v.as_str())
                    {
                        self.add_exact_url(url);
                    }
                    if let Some(src_url) = item
                        .get("source")
                        .and_then(|s| s.get("url"))
                        .and_then(|v| v.as_str())
                    {
                        self.add_git_repo(src_url);
                    }
                }
            }
        }
    }

    fn parse_nuget_packages_lock(&mut self, content: &str) {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return;
        };
        let Some(deps_by_tfm) = root.get("dependencies").and_then(|v| v.as_object()) else {
            return;
        };
        for (_tfm, pkgs_val) in deps_by_tfm {
            let Some(pkgs) = pkgs_val.as_object() else {
                continue;
            };
            for (pkg_name, meta) in pkgs {
                if let Some(ver) = meta.get("resolved").and_then(|v| v.as_str()) {
                    self.add_package("nuget", pkg_name, ver);
                }
            }
        }
    }

    fn parse_swift_package_resolved(&mut self, content: &str) {
        let Ok(root) = serde_json::from_str::<Value>(content) else {
            return;
        };
        // v2/v3 top-level "pins", or v1 "object.pins"
        let pins = root
            .get("pins")
            .and_then(|v| v.as_array())
            .or_else(|| {
                root.get("object")
                    .and_then(|o| o.get("pins"))
                    .and_then(|v| v.as_array())
            });
        let Some(pins) = pins else {
            return;
        };
        for pin in pins {
            if let Some(loc) = pin
                .get("location")
                .or_else(|| pin.get("repositoryURL"))
                .and_then(|v| v.as_str())
            {
                self.add_git_repo(loc);
            }
        }
    }
}

/// Canonicalizes ecosystem aliases onto the lockfile/proxy ecosystem family key.
pub fn canonical_ecosystem(eco: &str) -> String {
    match eco.trim().to_ascii_lowercase().as_str() {
        "npm" | "pnpm" | "yarn" | "bun" | "node" | "jsr" | "jsr-npm" => "npm".to_string(),
        "pypi" | "pip" | "uv" | "poetry" | "python" | "pypi-files" => "pypi".to_string(),
        "cargo" | "cargo-index" | "cargo-dl" | "rust" | "crates" => "cargo".to_string(),
        "go" | "golang" | "goproxy" | "gosum" => "go".to_string(),
        "pub" | "dart" | "flutter" => "pub".to_string(),
        "rubygems" | "ruby" | "bundler" | "gem" => "rubygems".to_string(),
        "composer" | "packagist" | "php" => "composer".to_string(),
        "nuget" | "dotnet" | "csharp" => "nuget".to_string(),
        "scarb" | "cairo" => "scarb".to_string(),
        "swift" | "swiftpm" | "git" | "git-ro" => "git".to_string(),
        other => other.to_string(),
    }
}

/// PEP 503 package name normalization: lowercase and replace runs of `[-_.]+` with `-`.
pub fn normalize_pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

/// Unescapes Go module proxy `!` encoding (`!a` -> `A`) into canonical case-sensitive module path.
pub fn unescape_go_path(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        if ch == '!' {
            if let Some(next) = chars.next() {
                out.push(next.to_ascii_uppercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn normalize_pkg_name(canonical_eco: &str, name: &str) -> String {
    let trimmed = name.trim();
    match canonical_eco {
        "pypi" => normalize_pep503(trimmed),
        "cargo" | "scarb" | "nuget" | "composer" | "pub" => trimmed.to_ascii_lowercase(),
        "npm" | "rubygems" => trimmed.to_string(),
        "go" => unescape_go_path(trimmed),
        _ => trimmed.to_string(),
    }
}

pub fn normalize_version(canonical_eco: &str, version: &str) -> String {
    let v = version.trim();
    match canonical_eco {
        "nuget" | "pypi" => v.to_ascii_lowercase(),
        "composer" => v.strip_prefix(['v', 'V']).unwrap_or(v).to_string(),
        _ => v.to_string(),
    }
}

pub fn normalize_git_repo_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().split('#').next()?.split('?').next()?.trim();
    let https_like = if let Some(rest) = trimmed.strip_prefix("git+https://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ssh://git@") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("git@") {
        let (host, path) = rest.split_once(':')?;
        format!("https://{host}/{path}")
    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else if trimmed.starts_with("git://") {
        format!("https://{}", trimmed.trim_start_matches("git://"))
    } else {
        return None;
    };
    let without_scheme = https_like
        .strip_prefix("https://")
        .or_else(|| https_like.strip_prefix("http://"))?;
    let (host, path) = without_scheme.split_once('/')?;
    if host.is_empty() {
        return None;
    }
    let clean_path = path
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or(path.trim_end_matches('/'));
    if clean_path.is_empty() {
        return None;
    }
    Some(format!(
        "https://{}/{}",
        host.to_ascii_lowercase(),
        clean_path.to_ascii_lowercase()
    ))
}

pub fn normalize_artifact_url(raw: &str) -> Option<String> {
    let no_frag = raw.trim().split('#').next()?.trim();
    if no_frag.starts_with("https://") || no_frag.starts_with("http://") {
        Some(no_frag.to_string())
    } else {
        None
    }
}

fn should_skip_scan_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".cargo"
            | ".gradle"
            | ".dart_tool"
            | ".build"
            | "vendor"
            | "dist"
            | "build"
    ) || name.starts_with(".aegis-")
}

fn is_known_lockfile_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "cargo.lock"
            | "scarb.lock"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "uv.lock"
            | "poetry.lock"
            | "go.sum"
            | "go.mod"
            | "pubspec.lock"
            | "gemfile.lock"
            | "composer.lock"
            | "packages.lock.json"
            | "package.resolved"
    ) || lower == "requirements.txt"
        || (lower.starts_with("requirements") && lower.ends_with(".txt"))
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_toml_kv(line: &str) -> Option<(&str, String)> {
    let (k, raw_v) = line.split_once('=')?;
    let key = k.trim();
    let v = raw_v.trim();
    if key.is_empty() || !v.starts_with('"') {
        return None;
    }
    let end = v[1..].find('"')?;
    Some((key, v[1..1 + end].to_string()))
}

fn strip_node_modules_prefix(key: &str) -> &str {
    if key.is_empty() {
        return "";
    }
    if let Some(pos) = key.rfind("node_modules/") {
        &key[pos + "node_modules/".len()..]
    } else {
        key
    }
}

fn split_name_at_last_at(spec: &str) -> Option<(&str, &str)> {
    let at_pos = spec.rfind('@')?;
    if at_pos == 0 {
        return None;
    }
    let name = &spec[..at_pos];
    let ver = &spec[at_pos + 1..];
    if name.is_empty() || ver.is_empty() {
        return None;
    }
    Some((name, ver))
}

fn split_pnpm_slash_format(core: &str) -> Option<(&str, &str)> {
    let slash_pos = core.rfind('/')?;
    if slash_pos == 0 {
        return None;
    }
    let name = &core[..slash_pos];
    let ver = &core[slash_pos + 1..];
    if ver.chars().next()?.is_ascii_digit() {
        Some((name, ver))
    } else {
        None
    }
}

fn extract_yarn_descriptor_name(descriptor: &str) -> Option<&str> {
    // Handles `pkg@^1.0.0`, `@scope/pkg@npm:^1.0.0`, `@scope/pkg@^1.0.0`
    let search_start = if descriptor.starts_with('@') { 1 } else { 0 };
    let rel_at = descriptor[search_start..].find('@')?;
    let abs_at = search_start + rel_at;
    let name = &descriptor[..abs_at];
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn split_csv_respecting_quotes(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quote: Option<char> = None;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        match in_quote {
            Some(q) if ch == q => in_quote = None,
            Some(_) => {}
            None => {
                if ch == '"' || ch == '\'' {
                    in_quote = Some(ch);
                } else if ch == ',' {
                    out.push(&s[start..idx]);
                    start = idx + 1;
                }
            }
        }
    }
    if start <= s.len() {
        out.push(&s[start..]);
    }
    out
}

fn extract_quoted_urls(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(q1) = rest.find('"') {
        let after = &rest[q1 + 1..];
        let Some(q2) = after.find('"') else {
            break;
        };
        let candidate = &after[..q2];
        if candidate.starts_with("https://")
            || candidate.starts_with("http://")
            || candidate.starts_with("git+https://")
        {
            out.push(candidate.to_string());
        }
        rest = &after[q2 + 1..];
    }
    out
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let mut cleaned = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    escape = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            cleaned.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            cleaned.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
        }
        cleaned.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&cleaned).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_and_scarb_locks_including_git_sources() {
        let mut allow = LockfileAllowlist::new();
        let cargo = r#"
version = 3

[[package]]
name = "serde_json"
version = "1.0.140"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "custom_crate"
version = "0.2.1"
source = "git+https://github.com/Acme-Org/custom-crate.git?branch=main#deadbeef"
"#;
        allow.parse_file(Path::new("Cargo.lock"), cargo);
        assert!(allow.is_package_allowed("cargo", "serde_json"));
        assert!(allow.is_version_allowed("cargo", "serde_json", "1.0.140"));
        assert!(!allow.is_version_allowed("cargo", "serde_json", "1.0.139"));
        assert!(!allow.is_package_allowed("cargo", "serde-json"));
        assert!(allow.is_git_repo_allowed("https://github.com/acme-org/custom-crate.git"));

        let scarb = r#"
version = 1
[[package]]
name = "openzeppelin_token"
version = "0.20.0"
source = "registry+https://scarbs.xyz"
"#;
        allow.parse_file(Path::new("Scarb.lock"), scarb);
        assert!(allow.is_version_allowed("scarb", "openzeppelin_token", "0.20.0"));
    }

    #[test]
    fn parses_npm_pnpm_yarn_bun_locks() {
        let mut allow = LockfileAllowlist::new();
        let pkg_lock = r#"{
          "name": "app",
          "lockfileVersion": 3,
          "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "node_modules/lodash": {
              "version": "4.17.21",
              "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
            },
            "node_modules/a/node_modules/@types/node": {
              "version": "22.5.4",
              "resolved": "https://registry.npmjs.org/@types/node/-/node-22.5.4.tgz"
            }
          }
        }"#;
        allow.parse_file(Path::new("package-lock.json"), pkg_lock);
        assert!(allow.is_version_allowed("npm", "lodash", "4.17.21"));
        assert!(allow.is_version_allowed("npm", "@types/node", "22.5.4"));
        assert!(allow.is_url_allowed("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"));

        let pnpm = r#"
lockfileVersion: '9.0'
packages:
  '@babel/core@7.25.2':
    resolution: {integrity: sha512-x}
  'ms@2.1.3(supports-color@5.5.0)':
    resolution: {integrity: sha512-y}
"#;
        allow.parse_file(Path::new("pnpm-lock.yaml"), pnpm);
        assert!(allow.is_version_allowed("pnpm", "@babel/core", "7.25.2"));
        assert!(allow.is_version_allowed("npm", "ms", "2.1.3"));

        let yarn = r#"
# yarn lockfile v1
"@scope/pkg@^1.0.0", "@scope/pkg@~1.0.1":
  version "1.0.5"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.0.5.tgz#hash"
"#;
        allow.parse_file(Path::new("yarn.lock"), yarn);
        assert!(allow.is_version_allowed("yarn", "@scope/pkg", "1.0.5"));
        assert!(allow.is_url_allowed("https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.0.5.tgz"));

        let bun = r#"{
          "lockfileVersion": 1,
          // comment
          "packages": {
            "zod": ["zod@3.24.2", "", {}, "sha512-abc",],
            "@hono/node-server": ["@hono/node-server@1.13.8", "", {}, "sha512-def",],
          },
        }"#;
        allow.parse_file(Path::new("bun.lock"), bun);
        assert!(allow.is_version_allowed("bun", "zod", "3.24.2"));
        assert!(allow.is_version_allowed("bun", "@hono/node-server", "1.13.8"));
    }

    #[test]
    fn parses_python_locks_with_pep503_normalization() {
        let mut allow = LockfileAllowlist::new();
        let uv = r#"
version = 1
[[package]]
name = "PyYAML"
version = "6.0.2"
sdist = { url = "https://files.pythonhosted.org/packages/pyyaml-6.0.2.tar.gz", hash = "sha256:123" }

[[package]]
name = "zope.interface"
version = "7.2"
wheels = [
  { url = "https://files.pythonhosted.org/packages/zope.interface-7.2.whl", hash = "sha256:456" },
]
"#;
        allow.parse_file(Path::new("uv.lock"), uv);
        assert!(allow.is_version_allowed("pypi", "pyyaml", "6.0.2"));
        assert!(allow.is_version_allowed("uv", "zope-interface", "7.2"));
        assert!(allow.is_version_allowed("pypi", "zope_interface", "7.2"));
        assert!(allow.is_url_allowed("https://files.pythonhosted.org/packages/pyyaml-6.0.2.tar.gz"));

        let reqs = r#"
# comment
Django_REST_Framework==3.15.2 ; python_version >= "3.11" --hash=sha256:deadbeef
unpinned-pkg>=1.0.0
"#;
        allow.parse_file(Path::new("requirements-dev.txt"), reqs);
        assert!(allow.is_version_allowed("pypi", "django-rest-framework", "3.15.2"));
        assert!(!allow.is_package_allowed("pypi", "unpinned-pkg"));
    }

    #[test]
    fn parses_go_pub_ruby_composer_nuget_swift() {
        let mut allow = LockfileAllowlist::new();
        let go_sum = "\
github.com/BurntSushi/toml v1.4.0 h1:abc=\n\
github.com/BurntSushi/toml v1.4.0/go.mod h1:def=\n";
        allow.parse_file(Path::new("go.sum"), go_sum);
        assert!(allow.is_version_allowed("go", "github.com/!burnt!sushi/toml", "v1.4.0"));

        let pub_lock = r#"
packages:
  http:
    dependency: "direct main"
    source: hosted
    version: "1.3.0"
"#;
        allow.parse_file(Path::new("pubspec.lock"), pub_lock);
        assert!(allow.is_version_allowed("pub", "http", "1.3.0"));

        let gem_lock = r#"
GEM
  remote: https://rubygems.org/
  specs:
    rack (3.1.8)
GIT
  remote: https://github.com/example/my-gem.git
"#;
        allow.parse_file(Path::new("Gemfile.lock"), gem_lock);
        assert!(allow.is_version_allowed("rubygems", "rack", "3.1.8"));
        assert!(allow.is_git_repo_allowed("https://github.com/example/my-gem"));

        let composer_lock = r#"{
          "packages": [
            {
              "name": "monolog/monolog",
              "version": "3.8.0",
              "dist": { "url": "https://api.github.com/repos/Seldaek/monolog/zipball/abc" }
            }
          ]
        }"#;
        allow.parse_file(Path::new("composer.lock"), composer_lock);
        assert!(allow.is_version_allowed("composer", "monolog/monolog", "v3.8.0"));

        let nuget_lock = r#"{
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": { "type": "Direct", "resolved": "13.0.3" }
            }
          }
        }"#;
        allow.parse_file(Path::new("packages.lock.json"), nuget_lock);
        assert!(allow.is_version_allowed("nuget", "newtonsoft.json", "13.0.3"));

        let swift_resolved = r#"{
          "pins": [
            {
              "identity": "swift-argument-parser",
              "location": "https://github.com/apple/swift-argument-parser.git",
              "state": { "version": "1.5.0" }
            }
          ],
          "version": 2
        }"#;
        allow.parse_file(Path::new("Package.resolved"), swift_resolved);
        assert!(allow.is_git_repo_allowed("https://github.com/apple/swift-argument-parser"));
    }
}
