package handlers

import (
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func organization(r *kit.Request) error {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return kit.NotFound()
	}
	if !r.Actor.Can("members", "read") {
		return kit.Forbidden()
	}
	return nil
}

func listTeams(r *kit.Request) (*kit.Response, error) {
	if err := organization(r); err != nil {
		return nil, err
	}
	return kit.Page(r, stored(r, "team", r.Path["org"], nil))
}

func listTeamMembers(r *kit.Request) (*kit.Response, error) {
	if err := organization(r); err != nil {
		return nil, err
	}
	team := r.Path["org"] + "/" + r.Path["team_slug"]
	if _, ok := r.Store.Get("team", team); !ok {
		return nil, kit.NotFound()
	}
	role := r.Query.Get("role")
	return kit.Page(r, stored(r, "team_member", team, func(o kit.Object) bool { return role == "" || role == "all" || role == o["role"] }))
}

func listCollaborators(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "metadata")
	if err != nil {
		return nil, err
	}
	affiliation, permission := r.Query.Get("affiliation"), r.Query.Get("permission")
	return kit.Page(r, stored(r, "collaborator", key, func(o kit.Object) bool {
		permissions, _ := o["permissions"].(kit.Object)
		return (affiliation == "" || affiliation == "all" || affiliation == o["affiliation"]) && (permission == "" || permissions[permission] == true)
	}))
}

func listRepositoryTeams(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "administration")
	if err != nil {
		return nil, err
	}
	return kit.Page(r, stored(r, "repository_team", key, nil))
}

func listDeployKeys(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "administration")
	if err != nil {
		return nil, err
	}
	return kit.JSON(http.StatusOK, stored(r, "deploy_key", key, nil)), nil
}
