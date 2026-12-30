package handlers

import (
	"fmt"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func listDeployments(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "deployments")
	if err != nil {
		return nil, err
	}
	return kit.Page(r, newestFirst(stored(r, "deployment", key, func(o kit.Object) bool {
		for _, name := range []string{"environment", "ref", "sha", "task"} {
			if v := r.Query.Get(name); v != "" && v != o[name] {
				return false
			}
		}
		return true
	}), "created_at"))
}

func listDeploymentStatuses(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "deployments")
	if err != nil {
		return nil, err
	}
	for _, d := range r.Store.List("deployment", key) {
		if fmt.Sprint(d["id"]) == r.Path["deployment_id"] {
			return kit.Page(r, newestFirst(stored(r, "deployment_status", key+"/"+fmt.Sprint(d["n"]), nil), "created_at"))
		}
	}
	return nil, kit.NotFound()
}

func listEnvironments(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "actions")
	if err != nil {
		return nil, err
	}
	return kit.List(r, "environments", stored(r, "environment", key, nil), kit.WithTotal("total_count"))
}

func getEnvironment(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "actions")
	if err != nil {
		return nil, err
	}
	return one(r, "environment", key+"/"+r.Path["environment_name"])
}
