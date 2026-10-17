from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "web/index.html").read_text()
CSS = (ROOT / "web/assets/app.css").read_text()
JS = (ROOT / "web/assets/app.js").read_text()


def test_root_admin_runs_workspace_and_route_are_registered() -> None:
    assert 'id="adminRunsWorkspace"' in HTML
    assert 'id="adminRunsContent"' in HTML
    assert "['system','System'],['runs','Runs'],['telemetry','Telemetry']" in JS
    assert "isAdminRuns=()=>page==='admin'&&adminSection==='runs'" in JS
    assert "`/admin/${adminSection}/`" in JS


def test_runs_console_uses_compact_root_summary_api() -> None:
    assert "/api/v1/admin/runs?limit=250" in JS
    assert "/api/v1/operations?limit=250" not in JS
    assert "/api/v1/reconciliation-jobs?limit=250" not in JS
    assert "function adminRunRows()" in JS
    assert "function adminRunDetail(run,detailState={})" in JS
    assert "function adminQueueFlow(jobs)" in JS


def test_runs_console_preserves_retained_data_and_prevents_overlapping_loads() -> None:
    assert "adminRunsLoading||!force&&adminRunsData" in JS
    assert "Showing retained data · refresh failed" in JS
    assert "if(!isAdminRuns()||adminRunsLoading" in JS
    assert "if(isAdminRuns()){renderAdminRuns()" in JS


def test_run_detail_is_lazy_cached_and_non_overlapping() -> None:
    assert "adminRunDetailCache=new Map" in JS
    assert "adminRunDetailRequests=new Map" in JS
    assert "adminRunDetailErrors=new Map" in JS
    assert "adminRunDetailRequests.has(id)" in JS
    assert "'/api/v1/admin/runs/'+encodeURIComponent(id)" in JS
    assert "adminRunDetailCache.set(id" in JS
    assert "Showing retained detail" in JS
    assert "if(run&&!run.synthetic)loadAdminRunDetail(run.id)" in JS
    assert "if(selected&&!selected.synthetic&&!document.hidden)" in JS
    assert "cached?.run?.updated_at!==selected.updated_at" in JS


def test_synthetic_queue_jobs_keep_local_detail() -> None:
    assert "if(!run||run.synthetic)return" in JS
    assert "id:`job:${job.work_key}`" in JS
    assert "state.reconciliation_jobs" in JS


def test_runs_console_has_responsive_execution_visuals() -> None:
    assert ".run-execution-rail{" in CSS
    assert ".run-waterfall{" in CSS
    assert ".queue-flow{" in CSS
    assert ".run-trend{" in CSS
    assert "@media(max-width:46rem)" in CSS


def test_runs_console_uses_real_gates_and_preserves_operator_context() -> None:
    assert "function runWorkflowTemplate(kind)" in JS
    assert "['verify','promote'].includes(key)" in JS
    assert "runHasRollback(run)" in JS
    assert "Array.isArray(job.depends_on)" in JS
    assert "queue-flow-edge" in CSS
    assert "captureAdminRunUiState()" in JS
    assert "restoreAdminRunUiState(selected)" in JS
    assert ".run-detail:not(.empty){order:-1}" in CSS
    assert "adminRunAffectedResources(run" in JS
    assert "if(isAdminRuns())await loadAdminRuns(true);else await load()" in JS


def test_runs_group_jobs_and_focus_mobile_detail() -> None:
    assert "jobsByOperation.get(id).push(job)" in JS
    assert "jobs:related" in JS
    assert "for(const job of related)seen.add(job.work_key)" in JS
    assert "matchMedia('(max-width:70rem)').matches" in JS
    assert "scrollIntoView({behavior:'smooth',block:'start'})" in JS
