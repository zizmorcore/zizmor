use anyhow::Ok;

use zizmor_dev::{OutputMode, WorkspaceBuilder, Zizmor, input_under_test};

#[test]
fn test_missing_cooldown() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test(
                "dependabot-cooldown/missing/dependabot.yml"
            ))
            .run()?,
        @"
    warning[dependabot-cooldown]: insufficient cooldown in Dependabot updates
     --> @@INPUT@@:4:5
      |
    4 |   - package-ecosystem: pip
      |     ^^^^^^^^^^^^^^^^^^^^^^ insufficient implicit default-days (less than 7)
      |
      = note: audit confidence → High
      = note: this finding has an auto-fix

    1 findings (1 safe fixes): 0 informational, 0 low, 1 medium, 0 high
    "
    );

    Ok(())
}

#[test]
fn test_no_default_days() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test(
                "dependabot-cooldown/no-default-days/dependabot.yml"
            ))
            .run()?,
        @"
    warning[dependabot-cooldown]: insufficient cooldown in Dependabot updates
     --> @@INPUT@@:6:5
      |
    6 |     cooldown: {}
      |     ^^^^^^^^^^^^ insufficient implicit default-days (less than 7)
      |
      = note: audit confidence → High
      = note: this finding has an auto-fix

    1 findings (1 safe fixes): 0 informational, 0 low, 1 medium, 0 high
    ");

    Ok(())
}

#[test]
fn test_default_days_too_short() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test(
                "dependabot-cooldown/default-days-too-short/dependabot.yml"
            ))
            .run()?,
        @"
    warning[dependabot-cooldown]: insufficient cooldown in Dependabot updates
     --> @@INPUT@@:7:7
      |
    7 |       default-days: 2
      |       ^^^^^^^^^^^^^^^ insufficient default-days configured (less than 7)
      |
      = note: audit confidence → High
      = note: this finding has an auto-fix

    1 findings (1 safe fixes): 0 informational, 0 low, 1 medium, 0 high
    ");

    Ok(())
}

#[test]
fn test_config_not_number() -> anyhow::Result<()> {
    // dependabot-cooldown audit config is invalid.
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .expects_failure(1)
            .input(input_under_test("neutral.yml"))
            .config(input_under_test("dependabot-cooldown/configs/invalid-cooldown-not-number.yml"))
            .output(OutputMode::Stderr)
            .run()?,
        @"
     INFO zizmor: 🌈 zizmor v@@VERSION@@
    fatal: no audit was performed
    error: configuration error in @@CONFIG@@
     |
     = help: check the configuration for the 'dependabot-cooldown' rule
     = help: see: https://docs.zizmor.sh/audits/#dependabot-cooldown-configuration

    Caused by:
        0: configuration error in @@CONFIG@@
        1: invalid syntax for audit `dependabot-cooldown`
        2: invalid type: string, expected a nonzero usize
    "
    );

    Ok(())
}

#[test]
fn test_invalid_config_zero_days() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .expects_failure(1)
            .input(input_under_test("neutral.yml"))
            .config(input_under_test("dependabot-cooldown/configs/invalid-cooldown-zero-days.yml"))
            .output(OutputMode::Stderr)
            .run()?,
        @"
     INFO zizmor: 🌈 zizmor v@@VERSION@@
    fatal: no audit was performed
    error: configuration error in @@CONFIG@@
     |
     = help: check the configuration for the 'dependabot-cooldown' rule
     = help: see: https://docs.zizmor.sh/audits/#dependabot-cooldown-configuration

    Caused by:
        0: configuration error in @@CONFIG@@
        1: invalid syntax for audit `dependabot-cooldown`
        2: invalid value: integer `0`, expected a nonzero usize
    "
    );

    Ok(())
}

#[test]
fn test_invalid_config_negative_days() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .expects_failure(1)
            .input(input_under_test("neutral.yml"))
            .config(input_under_test("dependabot-cooldown/configs/invalid-cooldown-negative-days.yml"))
            .output(OutputMode::Stderr)
            .run()?,
        @"
     INFO zizmor: 🌈 zizmor v@@VERSION@@
    fatal: no audit was performed
    error: configuration error in @@CONFIG@@
     |
     = help: check the configuration for the 'dependabot-cooldown' rule
     = help: see: https://docs.zizmor.sh/audits/#dependabot-cooldown-configuration

    Caused by:
        0: configuration error in @@CONFIG@@
        1: invalid syntax for audit `dependabot-cooldown`
        2: invalid value: integer out of range, expected a nonzero usize
    "
    );

    Ok(())
}

#[test]
fn test_config_short_cooldown_permitted() -> anyhow::Result<()> {
    // A very short cooldown, but permitted by config.
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("dependabot-cooldown/default-days-too-short/dependabot.yml"))
            .config(input_under_test("dependabot-cooldown/configs/cooldown-one-day.yml"))
            .run()?,
        @"No findings to report. Good job!"
    );

    Ok(())
}

#[test]
fn test_multi_ecosystem_group_with_cooldown() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test(
                "dependabot-cooldown/multi-ecosystem-group-with-cooldown/dependabot.yml"
            ))
            .args(["--pedantic"])
            .run()?,
        @"No findings to report. Good job!"
    );

    Ok(())
}

#[test]
fn test_opentofu_cooldown() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("dependabot-cooldown/opentofu-no-cooldown/dependabot.yml"))
            .run()?,
        @"
    warning[dependabot-cooldown]: insufficient cooldown in Dependabot updates
     --> @@INPUT@@:5:5
      |
    5 |   - package-ecosystem: opentofu
      |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^ insufficient implicit default-days (less than 7)
      |
      = note: audit confidence → High
      = note: this finding has an auto-fix

    1 findings (1 safe fixes): 0 informational, 0 low, 1 medium, 0 high
    "
    );

    Ok(())
}

#[test]
fn test_fix_missing_cooldown() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: pip
    directory: /
    schedule:
      interval: daily
    insecure-external-code-execution: deny
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @r#"
    @@ -2,8 +2,10 @@
     version: 2
     ⏎
     updates:
    -  - package-ecosystem: pip
    +  -
    +    package-ecosystem: pip
         directory: /
         schedule:
           interval: daily
         insecure-external-code-execution: deny
    +    "cooldown": {"default-days": 7}
    "#
    );
    Ok(())
}

#[test]
fn test_fix_missing_default_days() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: pip
    directory: /
    cooldown: {}
    schedule:
      interval: daily
    insecure-external-code-execution: deny
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @r#"
    @@ -4,7 +4,7 @@
     updates:
       - package-ecosystem: pip
         directory: /
    -    cooldown: {}
    +    cooldown: {"default-days": 7}
         schedule:
           interval: daily
         insecure-external-code-execution: deny
    "#
    );
    Ok(())
}

#[test]
fn test_fix_insufficient_default_days() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: pip
    directory: /
    cooldown:
      default-days: 2
    schedule:
      interval: daily
    insecure-external-code-execution: deny
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @"
    @@ -5,7 +5,7 @@
       - package-ecosystem: pip
         directory: /
         cooldown:
    -      default-days: 2
    +      default-days: 7
         schedule:
           interval: daily
         insecure-external-code-execution: deny
    "
    );
    Ok(())
}

#[test]
fn test_fix_insufficient_semver_days() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: npm
    directory: /
    cooldown:
      default-days: 1
      semver-major-days: 2
      semver-minor-days: 3
      semver-patch-days: 4
    schedule:
      interval: daily
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @"
    @@ -6,8 +6,8 @@
         directory: /
         cooldown:
           default-days: 1
    -      semver-major-days: 2
    -      semver-minor-days: 3
    -      semver-patch-days: 4
    +      semver-major-days: 7
    +      semver-minor-days: 7
    +      semver-patch-days: 7
         schedule:
           interval: daily
    "
    );
    Ok(())
}

#[test]
fn test_fix_missing_default_days_with_semver() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: npm
    directory: /
    cooldown:
      semver-major-days: 14
      semver-minor-days: 2
    schedule:
      interval: daily
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @r#"
    @@ -6,6 +6,7 @@
         directory: /
         cooldown:
           semver-major-days: 14
    -      semver-minor-days: 2
    +      semver-minor-days: 7
    +      "default-days": 7
         schedule:
           interval: daily
    "#
    );
    Ok(())
}

#[test]
fn test_fix_multiple_updates() -> anyhow::Result<()> {
    let dependabot_content = r#"
version: 2

updates:
  - package-ecosystem: pip
    directory: /
    schedule:
      interval: daily

  - package-ecosystem: npm
    directory: /
    cooldown:
      default-days: 1
    schedule:
      interval: weekly
"#;

    let workspace = WorkspaceBuilder::default().is_git_repo(true).build()?;
    workspace.add_file(".github/dependabot.yml", dependabot_content);

    insta::assert_snapshot!(
        &workspace.diff(".github/dependabot.yml", |workspace| {
            Zizmor::cargo_bin()
                .args(["--fix=all"])
                .input(workspace.path())
                .run()
        })?,
        @r#"
    @@ -2,14 +2,16 @@
     version: 2
     ⏎
     updates:
    -  - package-ecosystem: pip
    +  -
    +    package-ecosystem: pip
         directory: /
         schedule:
           interval: daily
    -⏎
    -  - package-ecosystem: npm
    +    "cooldown": {"default-days": 7}
    +  -
    +    package-ecosystem: npm
         directory: /
         cooldown:
    -      default-days: 1
    +      default-days: 7
         schedule:
           interval: weekly
    "#
    );
    Ok(())
}
