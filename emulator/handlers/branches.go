package handlers

import (
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func listBranches(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	protected := r.Query.Get("protected")
	return kit.Page(r, stored(r, "branch", key, func(o kit.Object) bool { return protected == "" || o["protected"] == (protected == "true") }))
}

// getBranchProtection answers a branch that only a ruleset protects as one without protection.
func getBranchProtection(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "administration")
	if err != nil {
		return nil, err
	}
	if _, ok := r.Store.Get("branch", key+"/"+r.Path["branch"]); !ok {
		return nil, kit.Status(http.StatusNotFound, "Branch not found")
	}
	if _, ok := r.Store.Get("branch_protection", key+"/"+r.Path["branch"]); !ok {
		return nil, kit.Status(http.StatusNotFound, "Branch not protected")
	}
	return one(r, "branch_protection", key+"/"+r.Path["branch"])
}

// getBranchRules has an empty list for a branch that is not there, because a ruleset can be for branches to come.
func getBranchRules(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "metadata")
	if err != nil {
		return nil, err
	}
	return kit.Page(r, stored(r, "branch_rule", key, func(o kit.Object) bool { return o["branch"] == r.Path["branch"] }))
}
