package handlers

import "github.com/compliance-framework/ccf-plugin-harness/kit"

func listWorkflows(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "actions")
	if err != nil {
		return nil, err
	}
	return kit.List(r, "workflows", stored(r, "workflow", key, nil), kit.WithTotal("total_count"))
}

func listWorkflowRuns(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "actions")
	if err != nil {
		return nil, err
	}
	branch, event, status := r.Query.Get("branch"), r.Query.Get("event"), r.Query.Get("status")
	runs := stored(r, "workflow_run", key, func(o kit.Object) bool {
		return (branch == "" || branch == o["head_branch"]) && (event == "" || event == o["event"]) &&
			(status == "" || status == o["status"] || status == o["conclusion"])
	})
	return kit.List(r, "workflow_runs", newestFirst(runs, "created_at"), kit.WithTotal("total_count"))
}
