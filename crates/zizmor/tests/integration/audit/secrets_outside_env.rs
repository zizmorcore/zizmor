use anyhow::Result;

use zizmor_dev::{OutputMode, Zizmor, input_under_test};

#[test]
fn test_secrets_outside_env() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("secrets-outside-env.yml"))
            .args(["--persona=auditor"])
            .run()?,
        @"
    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:20:20
       |
    13 |     name: test
       |     ---- this job
    ...
    20 |           FOO: ${{ secrets.FOO }}
       |                    ^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    1 finding: 0 informational, 0 low, 1 medium, 0 high
    "
    );

    Ok(())
}

#[test]
fn test_config_invalid_variant() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
        .expects_failure(1)
        .input(input_under_test("neutral.yml"))
        .config(input_under_test("secrets-outside-env/configs/invalid-variant.yml"))
        .output(OutputMode::Stderr)
        .run()?,
        @"
     INFO zizmor: 🌈 zizmor v@@VERSION@@
    fatal: no audit was performed
    error: configuration error in @@CONFIG@@
     |
     = help: check the configuration for the 'secrets-outside-env' rule
     = help: see: https://docs.zizmor.sh/audits/#secrets-outside-env-configuration

    Caused by:
        0: configuration error in @@CONFIG@@
        1: invalid syntax for audit `secrets-outside-env`
        2: unknown field `mystery-variant`, expected `allow`
    "
    );
    Ok(())
}

#[test]
fn test_config_allow_none() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
        .args(["--persona=auditor"])
        .input(input_under_test("secrets-outside-env/multiple-secrets.yml"))
        .config(input_under_test("secrets-outside-env/configs/allow-none.yml"))
        .run()?,
        @"
    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:20:30
       |
    13 |     name: test
       |     ---- this job
    ...
    20 |           NOT_SO_SECRET: ${{ secrets.NOT_SO_SECRET }}
       |                              ^^^^^^^^^^^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:25:30
       |
    13 |     name: test
       |     ---- this job
    ...
    25 |           NOT_SO_SECRET: ${{ secrets.not_so_secret }}
       |                              ^^^^^^^^^^^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:30:30
       |
    13 |     name: test
       |     ---- this job
    ...
    30 |           NOT_SO_SECRET: ${{ secrets['not_so_secret'] }}
       |                              ^^^^^^^^^^^^^^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:35:35
       |
    13 |     name: test
       |     ---- this job
    ...
    35 |           ALSO_NOT_SO_SECRET: ${{ secrets.ALSO_NOT_SO_SECRET }}
       |                                   ^^^^^^^^^^^^^^^^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    4 findings: 0 informational, 0 low, 4 medium, 0 high
    "
    );
    Ok(())
}

#[test]
fn test_config_allow_one() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
        .args(["--persona=auditor"])
        .input(input_under_test("secrets-outside-env/multiple-secrets.yml"))
        .config(input_under_test("secrets-outside-env/configs/allow-one.yml"))
        .run()?,
        @"
    warning[secrets-outside-env]: secrets referenced without a dedicated environment
      --> @@INPUT@@:35:35
       |
    13 |     name: test
       |     ---- this job
    ...
    35 |           ALSO_NOT_SO_SECRET: ${{ secrets.ALSO_NOT_SO_SECRET }}
       |                                   ^^^^^^^^^^^^^^^^^^^^^^^^^^ secret is accessed outside of a dedicated environment
       |
       = note: audit confidence → High

    1 finding: 0 informational, 0 low, 1 medium, 0 high
    "
    );
    Ok(())
}

#[test]
fn test_config_allow_some() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
        .args(["--persona=auditor"])
        .input(input_under_test("secrets-outside-env/multiple-secrets.yml"))
        .config(input_under_test("secrets-outside-env/configs/allow-some.yml"))
        .run()?,
        @"No findings to report. Good job!"
    );
    Ok(())
}

/// Repro case for #2157: secrets-outside-env should honor an ignore comment
/// anywhere within the job block, not just on the exact line of the secret reference.
///
/// See: <https://github.com/zizmorcore/zizmor/issues/2157>
#[test]
fn test_issue_2157() -> Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
        .args(["--persona=auditor"])
        .input(input_under_test("secrets-outside-env/issue-2157-repro.yml"))
        .run()?,
        @"No findings to report. Good job! (1 ignored)"
    );
    Ok(())
}
