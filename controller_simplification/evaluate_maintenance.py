#!/usr/bin/env python3
"""Compare Week 3 Attempts 01/02/05: structure, correctness and harness timing."""
import argparse
import ast
import csv
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / 'network_validation/maintenance_evaluation/controllers.json'


def structure(path):
    """Descriptive AST counts; these are proxies, not maintainability scores."""
    source = path.read_text()
    tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    functions = [n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return {
        'physical_lines': len(source.splitlines()),
        'nonblank_noncomment_lines': sum(bool(line.strip()) and not line.lstrip().startswith('#') for line in source.splitlines()),
        'functions': len(functions),
        'classes': sum(isinstance(n, ast.ClassDef) for n in nodes),
        'if_statements': sum(isinstance(n, ast.If) for n in nodes),
        'conditional_expressions': sum(isinstance(n, ast.IfExp) for n in nodes),
        'loops': sum(isinstance(n, (ast.For, ast.AsyncFor, ast.While)) for n in nodes),
        'exception_handlers': sum(isinstance(n, ast.ExceptHandler) for n in nodes),
        'boolean_operators': sum(len(n.values) - 1 for n in nodes if isinstance(n, ast.BoolOp)),
        'longest_function_lines': max((n.end_lineno - n.lineno + 1 for n in functions), default=0),
    }


def write_csv(path, rows):
    if not rows:
        return
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def function_spans(records):
    rows = []
    for record in records:
        for version, key in (('baseline', 'starting_controller'), ('evaluated', 'controller_path')):
            path = ROOT / record[key]
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    rows.append({'controller': record['controller'], 'version': version,
                                 'path': record[key], 'function': node.name,
                                 'start_line': node.lineno, 'end_line': node.end_lineno,
                                 'span_lines': node.end_lineno - node.lineno + 1})
    return rows


def build_records(manifest_path=DEFAULT_MANIFEST):
    manifest = json.loads(Path(manifest_path).read_text())
    records = []
    labels = [item['controller'] for item in manifest['controllers']]
    if len(labels) != len(set(labels)) or not labels:
        raise ValueError('Controller labels must be nonempty and unique')
    for item in manifest['controllers']:
        label = item['controller']
        if not label or Path(label).name != label or label in ('.', '..'):
            raise ValueError('Controller label must be a single directory name')
        output = ROOT / item['controller_path']
        baseline = ROOT / item['starting_controller']
        sources = [(output, item['sha256']), (baseline, item['starting_sha256'])]
        sources.extend((ROOT / stage['path'], stage['sha256']) for stage in item.get('stages', []))
        for path, expected in sources:
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError('Frozen controller changed: ' + str(path))
        before, after = structure(baseline), structure(output)
        row = {'controller': label,
               'starting_controller': item['starting_controller'],
               'controller_path': str(output.relative_to(ROOT)),
               'sha256': item['sha256']}
        for key, value in after.items():
            row[key] = value
            row['baseline_' + key] = before[key]
            row['delta_' + key] = value - before[key]
        records.append(row)
    return records


def trajectory_metrics(manifest_path):
    manifest = json.loads(Path(manifest_path).read_text())
    return [dict(controller=item['controller'], stage=stage['stage'], path=stage['path'],
                 sha256=stage['sha256'], **structure(ROOT / stage['path']))
            for item in manifest['controllers'] for stage in item.get('stages', [])]


def summarize(batch, records, launches):
    cases, summary = [], []
    plan_path = batch / 'plan.json'
    plan = json.loads(plan_path.read_text()) if plan_path.exists() else None
    for record in records:
        label = record['controller']
        runs = [run for run in launches if run['controller'] == label]
        selected = []
        for run in runs:
            summaries = sorted((batch / run['directory']).glob('*/summary.json'))
            if len(summaries) != 1:
                run['evidence_error'] = 'Expected one runner summary, found %d' % len(summaries)
                continue
            for result in json.loads(summaries[0].read_text()):
                row = dict(result, controller=label, suite=run['suite'], repetition=run['repetition'])
                tables = row.pop('forwarding_table_checks', {})
                row.update({'tables_' + status.lower(): tables.get(status, 0) for status in ('PASS', 'FAIL', 'INCONCLUSIVE')})
                row.pop('traceback', None)
                row.pop('details', None)
                cases.append(row)
                selected.append(row)
        statuses = [row['status'] for row in selected]
        timings = [row['duration_seconds'] for row in selected if 'duration_seconds' in row]
        row = dict(record)
        row.update({status.lower(): statuses.count(status) for status in ('PASS', 'FAIL', 'ERROR', 'NOT_RUN')})
        row['completed_launches'] = len(runs)
        row['recorded_cases'] = len(selected)
        row['planned_cases'] = plan['case_executions'] // len(records) if plan else None
        row['launch_errors'] = sum(run['exit_code'] not in (0, 1) or 'evidence_error' in run for run in runs)
        row['evaluation_status'] = (
            'ERROR' if row['launch_errors'] or row['error'] else
            'INCOMPLETE' if not selected or row['not_run'] or (
                row['planned_cases'] is not None and len(selected) != row['planned_cases']
            ) else 'FAIL' if row['fail'] else 'PASS'
        )
        row['launch_wall_seconds'] = round(sum(run['wall_seconds'] for run in runs), 3)
        row['median_case_seconds'] = round(statistics.median(timings), 3) if timings else None
        for phase in ('startup', 'scenario', 'cleanup'):
            row[phase + '_seconds'] = round(sum(case.get(phase + '_seconds', 0) for case in selected), 3)
        for status in ('pass', 'fail', 'inconclusive'):
            row['tables_' + status] = sum(case['tables_' + status] for case in selected)
        summary.append(row)
    write_csv(batch / 'comparison.csv', summary)
    write_csv(batch / 'cases.csv', cases)
    (batch / 'comparison.json').write_text(json.dumps(summary, indent=2) + '\n')
    (batch / 'launches.json').write_text(json.dumps(launches, indent=2) + '\n')
    lines = ['Controller                         PASS FAIL ERROR NOT_RUN wall(s) median_case(s) lines delta ifs loops']
    for row in summary:
        lines.append('%-34s %4d %4d %5d %7d %7.1f %14s %5d %+5d %3d %5d' % (
            row['controller'], row['pass'], row['fail'], row['error'], row['not_run'],
            row['launch_wall_seconds'], row['median_case_seconds'], row['physical_lines'],
            row['delta_physical_lines'], row['if_statements'], row['loops']))
    lines += ['', 'Read plan.json and completed_launches/launch_errors in comparison.csv for completeness.',
              'Zero recorded failures does not establish that every planned case ran.',
              'Wall time includes the harness, capture waits and network lifecycle; it is not forwarding latency.',
              'Code counts are descriptive proxies, not maintainability scores. Inconclusive tables remain unverified.']
    (batch / 'report.txt').write_text('\n'.join(lines) + '\n')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', action='store_true')
    parser.add_argument('--static-only', action='store_true')
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST,
                        help='Frozen controller paths and hashes; default Week 3 Attempts 01/02/05')
    parser.add_argument('--mode', choices=['regression', 'history', 'both'], default='both')
    parser.add_argument('--configuration', action='append', help='Repeat to select networks; default single_switch_3_hosts')
    parser.add_argument('--repetitions', type=int, default=1)
    parser.add_argument('--ryu-manager', default=str(Path.home() / 'sdn-project/.venv/bin/ryu-manager'))
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error('--repetitions must be positive')
    try:
        records = build_records(args.manifest)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    configurations = args.configuration or ['single_switch_3_hosts']
    sys.path.insert(0, str(ROOT / 'network_validation'))
    from Helpers.topology import load_configurations
    load_configurations(ROOT / 'network_validation/network_configurations.json', configurations)
    definitions = {
        'regression': ROOT / 'network_validation/development_cases.json',
        'history': ROOT / 'network_validation/history_sequences/current_capabilities.json',
    }
    suites = list(definitions) if args.mode == 'both' else [args.mode]
    plan = {'configurations': configurations, 'suites': suites, 'repetitions': args.repetitions,
            'controllers': records, 'case_executions': len(records) * len(configurations) * args.repetitions * sum(len(json.loads(definitions[s].read_text())) for s in suites)}
    if args.plan:
        print(json.dumps(plan, indent=2))
        return 0
    if not args.static_only:
        if sys.platform != 'linux' or not os.access(args.ryu_manager, os.X_OK):
            parser.error('Run in Ubuntu with executable --ryu-manager, or use --static-only')
        if subprocess.run(['sudo', '-v']).returncode:
            return 2
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    batch = ROOT / 'controller_simplification/results' / ('maintenance_' + timestamp)
    batch.mkdir(parents=True)
    (batch / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    shutil.copy(args.manifest, batch / 'controllers.json')
    write_csv(batch / 'structure.csv', records)
    write_csv(batch / 'functions.csv', function_spans(records))
    write_csv(batch / 'trajectory.csv', trajectory_metrics(args.manifest))
    shutil.copy(ROOT / 'network_validation/network_configurations.json', batch / 'network_configurations.json')
    for suite in suites:
        shutil.copy(definitions[suite], batch / (suite + '_cases.json'))
    if args.static_only:
        for row in records:
            print('%s: %d -> %d lines (%+d); %d functions; %d ifs; %d loops' % (
                row['controller'], row['baseline_physical_lines'], row['physical_lines'], row['delta_physical_lines'], row['functions'], row['if_statements'], row['loops']))
        print('Structure report:', batch / 'structure.csv')
        return 0
    launches = []
    outcome = 0
    print('%d case executions; sequential; one fresh network per case.' % plan['case_executions'], flush=True)
    try:
        for record in records:
            for repetition in range(1, args.repetitions + 1):
                for suite in suites:
                    build_records(args.manifest)  # Recheck frozen sources before every launch.
                    relative = Path(record['controller']) / ('%s_%02d' % (suite, repetition))
                    directory = batch / relative
                    directory.mkdir(parents=True)
                    command = ['sudo', '/usr/bin/python3', str(ROOT / 'network_validation/run_network_tests.py'),
                               '--controller', str(ROOT / record['controller_path']), '--suite', 'full',
                               '--case-file', str(batch / (suite + '_cases.json')),
                               '--configuration-file', str(batch / 'network_configurations.json'),
                               '--ryu-manager', args.ryu_manager, '--results-directory', str(directory), '--verbose']
                    for configuration in configurations:
                        command += ['--configuration', configuration]
                    print('\n%s / %s / repetition %d' % (record['controller'], suite, repetition), flush=True)
                    started = time.monotonic()
                    with (directory / 'terminal.log').open('w') as log:
                        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                              text=True, errors='replace') as process:
                            for line in process.stdout:
                                print(line, end='', flush=True)
                                log.write(line)
                                log.flush()
                            code = process.wait()
                    launches.append({'controller': record['controller'], 'suite': suite, 'repetition': repetition,
                                     'directory': str(relative), 'exit_code': code,
                                     'wall_seconds': round(time.monotonic() - started, 3)})
                    summary = summarize(batch, records, launches)
                    if code not in (0, 1) or any(row['launch_errors'] for row in summary):
                        print('Execution/evidence error: stopping for investigation.', flush=True)
                        return 2
                    if code == 1:
                        outcome = 1
    finally:
        if subprocess.run(['sudo', 'chown', '-R', '%d:%d' % (os.getuid(), os.getgid()), str(batch)]).returncode:
            outcome = 2
        summarize(batch, records, launches)
        print('\nReports and evidence:', batch, flush=True)
    print('Controller                         PASS FAIL ERROR  wall(s)  median case(s)')
    for row in summarize(batch, records, launches):
        print('%-34s %4d %4d %5d %8.1f %15s' % (row['controller'], row['pass'], row['fail'], row['error'], row['launch_wall_seconds'], row['median_case_seconds']))
    return outcome


if __name__ == '__main__':
    sys.exit(main())
