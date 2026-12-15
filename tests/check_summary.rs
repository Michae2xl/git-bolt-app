use git_bolt::chain::CommitmentStatus;
use git_bolt_app::verify::{CommitCheck, PrVerification};

fn row(status: CommitmentStatus) -> CommitCheck {
    CommitCheck {
        sha1: "a".repeat(40),
        blake3_id: (status == CommitmentStatus::Verified).then(|| "b".repeat(64)),
        status,
    }
}

#[test]
fn large_checks_retain_late_failures_and_the_full_verdict() {
    let mut commits = vec![row(CommitmentStatus::Verified); 1800];
    commits.push(row(CommitmentStatus::Absent));
    let pr = PrVerification { commits };
    let (title, md) = pr.to_check_output();
    assert!(md.len() <= 60 * 1024);
    assert!(!pr.all_verified());
    assert!(title.starts_with("1 of 1801 "));
    assert!(md.contains("**Missing**"));
    assert!(md.lines().nth(2).unwrap().contains("**Missing**"));
    let shown = md.lines().filter(|line| line.starts_with("| `")).count();
    assert!(md.contains(&format!("Showing {shown} of 1801 commits")));
    assert!(md.contains("0 failures omitted"));
}

#[test]
fn review_failures_take_priority_even_after_many_missing_rows() {
    let mut commits = vec![row(CommitmentStatus::Absent); 2000];
    commits.push(row(CommitmentStatus::DigestMismatch {
        message: "mismatch".into(),
    }));
    let (title, md) = PrVerification { commits }.to_check_output();
    assert!(title.starts_with("2001 of 2001 "));
    assert!(md.len() <= 60 * 1024);
    assert!(md.contains("**Digest mismatch**"));
    assert!(md.lines().nth(2).unwrap().contains("**Digest mismatch**"));
    let omitted = 2000 - md.matches("**Missing**").count();
    assert!(md.contains(&format!("{omitted} failures omitted")));
}

#[test]
fn long_unicode_diagnostics_stay_in_one_table_cell() {
    let commits = vec![row(CommitmentStatus::Malformed {
        message: format!("bad | record\r\n{}", "⚡".repeat(30_000)),
    })];
    let (_, md) = PrVerification { commits }.to_check_output();
    assert!(md.len() < 2048);
    assert!(md.contains("bad &#124; record"));
    assert!(md.contains('…'));
    assert_eq!(
        md.lines().filter(|l| l.contains("**Malformed**")).count(),
        1
    );
}

#[test]
fn successful_summary_limits_rows_without_changing_the_outcome() {
    let pr = PrVerification {
        commits: vec![row(CommitmentStatus::Verified); 2000],
    };
    let (title, md) = pr.to_check_output();
    assert!(pr.all_verified());
    assert!(title.starts_with("All 2000 "));
    assert!(md.len() <= 60 * 1024);
    assert!(md.contains("0 failures omitted"));
    assert!(!md.contains("### "));
}

#[test]
fn short_checks_keep_the_original_commit_order() {
    let commits = vec![
        row(CommitmentStatus::Verified),
        row(CommitmentStatus::Absent),
    ];
    let (_, md) = PrVerification { commits }.to_check_output();
    let mut rows = md.lines().skip(2);
    assert!(rows.next().unwrap().contains("Verified"));
    assert!(rows.next().unwrap().contains("**Missing**"));
    assert!(!md.contains("failures omitted"));
}
