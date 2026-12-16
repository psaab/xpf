#!/usr/bin/env python3
"""
Fast dedup check for new findings against prior reviews + issues.
Handles dynamic model naming: claude-spark-1.1 -> claude-spark, muse- -> claude-, version stripping.

Usage: python3 scripts/review-dedup-check.py "NAT pool overflow" [--check-issues | --no-check-issues]
"""

import argparse, json, re, sys, glob, os
from collections import defaultdict

REPO_ISSUE_INDEX = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'docs', 'issues', 'issue-pr-index.json',
)
ISSUE_INDEX_PATHS = (
    '/var/tmp/deep-review-work/issue-pr-index.json',
    '/tmp/issue-pr-index.json',
    REPO_ISSUE_INDEX,
)

def normalize_whoami(raw):
    if not raw:
        return "unknown"
    raw = raw.lower()
    raw = re.sub(r'^muse-', 'claude-', raw)
    if raw.startswith('claude-'):
        parts = raw.split('-')
        who = f"{parts[0]}-{parts[1]}" if len(parts) >= 2 else parts[0]
    else:
        who = raw.split('-')[0]
    who = re.sub(r'-[0-9]+(\.[0-9]+)*$', '', who)
    who = re.sub(r'-[0-9]{8,}$', '', who)
    return who or "unknown"

def is_result_report(path):
    """Research/triage derivatives are status evidence, not fresh discoveries."""
    return os.path.basename(path).startswith(('report-', 'result-'))

def load_review_titles():
    cached_titles = []
    # Current and legacy indexes are leads, not an exhaustive report inventory.
    for index in ('/var/tmp/deep-review-work/review-index.json', '/tmp/review-index.json'):
        try:
            data = json.loads(open(index).read())
            for entry in data:
                if is_result_report(entry['filename']):
                    continue
                for t in entry.get('titles', []):
                    cached_titles.append((entry['filename'], t))
        except:
            pass
    # Always scan active, finished and legacy history: an older cached index may
    # miss a newly published or archived report. Do not create discovery aliases.
    paths = (glob.glob('/var/tmp/deep-review-reports/*-review*.md')
             + glob.glob('/var/tmp/deep-review-finished/*-review*.md')
             + glob.glob('/tmp/*-review*.md'))
    titles = []
    paths_by_basename = defaultdict(set)
    derivatives = set()
    for path in paths:
        paths_by_basename[os.path.basename(path)].add(os.path.abspath(path))
        if is_result_report(path):
            continue
        try:
            content = open(path, 'r', errors='ignore').read()
            if re.search(r'^Artifact kind:\s*research-result\s*$', content, re.MULTILINE | re.IGNORECASE):
                derivatives.add(os.path.abspath(path))
                continue
            for m in re.finditer(r'^Title\s*[:\-]\s*([^\n]+)', content, re.MULTILINE | re.IGNORECASE):
                titles.append((os.path.basename(path), m.group(1).strip()))
        except:
            pass
    retained_cache = []
    for filename, title in cached_titles:
        candidates = ({os.path.abspath(filename)} if os.path.dirname(filename)
                      else paths_by_basename.get(filename, set()))
        # A basename-only cache cannot distinguish equal names across roots.
        # If one is a known derivative, rely on fresh original-source rows;
        # do not guess that the cached title belongs to the other root.
        if candidates & derivatives:
            continue
        retained_cache.append((filename, title))
    return list(dict.fromkeys(retained_cache + titles))

def load_issue_titles_with_status(index_paths=None):
    paths = ISSUE_INDEX_PATHS if index_paths is None else index_paths
    titles = []
    loaded_sources = []
    missing_sources = []
    errored_sources = []
    for index in paths:
        try:
            with open(index) as fh:
                data = json.loads(fh.read())
        except FileNotFoundError:
            missing_sources.append(index)
            continue
        except Exception as exc:
            errored_sources.append((index, str(exc)))
            continue
        if not isinstance(data, dict) or not isinstance(data.get('issues'), list):
            errored_sources.append((index, 'expected JSON object with "issues" list'))
            continue
        loaded_sources.append(index)
        for item in data['issues']:
            if (
                isinstance(item, dict)
                and item.get('number') is not None
                and isinstance(item.get('title'), str)
            ):
                titles.append((f"ISSUE #{item['number']}", item['title']))
    deduped = list(dict.fromkeys(titles))
    status = {
        'loaded_sources': loaded_sources,
        'missing_sources': missing_sources,
        'errored_sources': errored_sources,
        'count': len(deduped),
    }
    return deduped, status

def load_issue_titles():
    titles, _status = load_issue_titles_with_status()
    return titles

def check_finding_with_stats(new_title, threshold=0.5, check_issues=True):
    """Check if new_title is similar to prior review or issue and return corpus stats."""
    new_words = set(re.findall(r'\b\w{3,}\b', new_title.lower()))
    matches = []
    review_titles = load_review_titles()
    for fname, title in review_titles:
        existing_words = set(re.findall(r'\b\w{3,}\b', title.lower()))
        if not existing_words or not new_words:
            continue
        overlap = new_words & existing_words
        jaccard = len(overlap) / len(new_words | existing_words) if (new_words | existing_words) else 0
        if jaccard > threshold or (len(overlap) >= 3 and len(overlap)/len(new_words) > 0.6):
            matches.append((fname, title, jaccard, overlap))
    issue_titles = []
    issue_status = None
    if check_issues:
        issue_titles, issue_status = load_issue_titles_with_status()
        for fname, title in issue_titles:
            existing_words = set(re.findall(r'\b\w{3,}\b', title.lower()))
            if not existing_words or not new_words:
                continue
            overlap = new_words & existing_words
            jaccard = len(overlap) / len(new_words | existing_words) if (new_words | existing_words) else 0
            if jaccard > threshold:
                matches.append((fname, title, jaccard, overlap))
    matches = sorted(matches, key=lambda x: x[2], reverse=True)
    stats = {
        'review_count': len(review_titles),
        'issue_count': len(issue_titles),
        'issue_status': issue_status,
        'issues_checked': bool(
            check_issues
            and issue_status
            and issue_status['loaded_sources']
            and len(issue_titles) > 0
        ),
    }
    return matches[:10], stats

def check_finding(new_title, threshold=0.5):
    """Check if new_title is similar to prior review or issue"""
    matches, _stats = check_finding_with_stats(new_title, threshold=threshold, check_issues=True)
    return matches

def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Check a finding title against prior review reports and issue indexes."
    )
    parser.add_argument("title", help="Finding title to check")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check-issues",
        action="store_true",
        help="Require at least one usable issue index (exit non-zero if unavailable).",
    )
    group.add_argument(
        "--no-check-issues",
        action="store_true",
        help="Skip issue-index lookup and report issues as NOT CHECKED.",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="Minimum Jaccard similarity threshold (default: 0.5).",
    )
    return parser.parse_args(argv)

def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    new_title = args.title
    check_issues = not args.no_check_issues
    print(f"Checking dedup for: {new_title}")
    print("Normalized whoami detection for current model:")
    raw = os.environ.get('ANTHROPIC_MODEL', '') or os.environ.get('CLAUDE_CODE_SUBAGENT_MODEL', '')
    print(f"  ANTHROPIC_MODEL={raw} -> normalized whoami={normalize_whoami(raw)}")
    matches, stats = check_finding_with_stats(
        new_title, threshold=args.threshold, check_issues=check_issues
    )
    issue_status = stats['issue_status']
    if args.no_check_issues:
        issue_summary = "NOT CHECKED (--no-check-issues)"
    elif stats['issues_checked']:
        sources = ", ".join(issue_status['loaded_sources'])
        issue_summary = f"{stats['issue_count']} titles from {len(issue_status['loaded_sources'])} source(s): {sources}"
    else:
        detail_parts = []
        if issue_status and issue_status['loaded_sources'] and stats['issue_count'] == 0:
            detail_parts.append(
                "empty_sources=" + ", ".join(issue_status['loaded_sources'])
            )
        if issue_status and issue_status['errored_sources']:
            detail_parts.append(
                "errors=" + "; ".join(f"{p}: {e}" for p, e in issue_status['errored_sources'])
            )
        if issue_status and issue_status['missing_sources']:
            detail_parts.append(f"missing={len(issue_status['missing_sources'])}")
        detail = ", ".join(detail_parts) or "no issue index configured"
        issue_summary = f"NOT CHECKED (0 usable issue titles; {detail})"
    print(f"Corpus consulted: reviews={stats['review_count']} titles, issues={issue_summary}")

    if args.check_issues and not stats['issues_checked']:
        print("ISSUE CORPUS NOT CHECKED — refusing to claim NEW finding without a usable issue index")
        return 1

    if matches:
        print(f"Found {len(matches)} potential duplicates:")
        for fname, title, jaccard, overlap in matches:
            print(f"  - {fname}: {title[:80]} (jaccard={jaccard:.2f}, overlap={overlap})")
        return 0

    if args.no_check_issues:
        print(
            f"No close matches found in {stats['review_count']} review titles "
            "(issue corpus NOT CHECKED due to --no-check-issues)"
        )
        return 0
    if not stats['issues_checked']:
        print(
            f"No close matches found in {stats['review_count']} review titles, "
            "but issue corpus was NOT CHECKED — cannot assert NEW finding"
        )
        return 0
    print(
        f"No close matches found across {stats['review_count']} review titles "
        f"and {stats['issue_count']} issue titles — likely NEW finding"
    )
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
