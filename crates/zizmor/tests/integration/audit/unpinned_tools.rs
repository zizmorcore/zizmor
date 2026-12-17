use zizmor_dev::{Zizmor, input_under_test};

#[test]
fn test_regular_persona() -> anyhow::Result<()> {
    insta::assert_snapshot!(Zizmor::cargo_bin().input(input_under_test("unpinned-tools.yml")).run()?, @"
    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:16:15
       |
    16 |       - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ omitting `version` implicitly selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:20:11
       |
    18 |       - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6
       |               ----------------------------------------------------------------- this action
    19 |         with:
    20 |           version: latest
       |           ^^^^^^^^^^^^^^^ selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:22:15
       |
    22 |       - uses: 1password/load-secrets-action@92467eb28f72e8255933372f1e0707c567ce2259 # v4.0.0
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ omitting `version` implicitly selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:26:11
       |
    24 |       - uses: 1password/load-secrets-action@92467eb28f72e8255933372f1e0707c567ce2259 # v4.0.0
       |               ---------------------------------------------------------------------- this action
    25 |         with:
    26 |           version: latest
       |           ^^^^^^^^^^^^^^^ selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:30:11
       |
    28 |       - uses: aquasecurity/setup-trivy@3fb12ec12f41e471780db15c232d5dd185dcb514 # v0.2.6
       |               ----------------------------------------------------------------- this action
    29 |         with:
    30 |           version: ${{ inputs.trivy-version }}
       |           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ tool version may be unpinned
       |
       = note: audit confidence → Low

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:32:15
       |
    32 |       - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ omitting `terraform_version` implicitly selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:36:11
       |
    34 |       - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
       |               ------------------------------------------------------------------ this action
    35 |         with:
    36 |           terraform_version: latest
       |           ^^^^^^^^^^^^^^^^^^^^^^^^^ selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:40:11
       |
    38 |       - uses: tailscale/github-action@064b10558093f38325e838ddea35486bdc6b1d5c # v4.4.0
       |               ---------------------------------------------------------------- this action
    39 |         with:
    40 |           version: latest
       |           ^^^^^^^^^^^^^^^ selects an unpinned tool version
       |
       = note: audit confidence → High

    8 findings: 0 informational, 0 low, 8 medium, 0 high
    ");

    Ok(())
}

#[test]
fn test_setup_just() -> anyhow::Result<()> {
    insta::assert_snapshot!(Zizmor::cargo_bin()
        .input(input_under_test("unpinned-tools/setup-just.yml"))
        .run()?, @r#"
    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:16:15
       |
    16 |       - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0
       |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ omitting `just-version` implicitly selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:19:11
       |
    17 |       - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0
       |               --------------------------------------------------------------- this action
    18 |         with:
    19 |           just-version: "*"
       |           ^^^^^^^^^^^^^^^^^ selects an unpinned tool version
       |
       = note: audit confidence → High

    warning[unpinned-tools]: action installs an unpinned external tool
      --> @@INPUT@@:22:11
       |
    20 |       - uses: extractions/setup-just@53165ef7e734c5c07cb06b3c8e7b647c5aa16db3 # v4.0.0
       |               --------------------------------------------------------------- this action
    21 |         with:
    22 |           just-version: ${{ inputs.just-version }}
       |           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ tool version may be unpinned
       |
       = note: audit confidence → Low

    3 findings: 0 informational, 0 low, 3 medium, 0 high
    "#);

    Ok(())
}

/// Regression test for #2059: steps gated with a statically-false `if:`
/// condition should not be audited, since they cannot execute.
#[test]
fn test_if_false_skipped() -> anyhow::Result<()> {
    insta::assert_snapshot!(
        Zizmor::cargo_bin()
            .input(input_under_test("unpinned-tools/if-false.yml"))
            .run()?,
        @"No findings to report. Good job! (1 ignored, 1 suppressed)"
    );

    Ok(())
}
