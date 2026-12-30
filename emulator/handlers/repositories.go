package handlers

import (
	"fmt"
	"net/http"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

// inFullOnly are the fields that a repository has in repos/get and not in a list.
var inFullOnly = []string{
	"allow_auto_merge", "allow_merge_commit", "allow_rebase_merge", "allow_squash_merge", "allow_update_branch", "anonymous_access_enabled",
	"master_branch", "merge_commit_message", "merge_commit_title", "organization", "parent", "source", "squash_merge_commit_message",
	"squash_merge_commit_title", "template_repository", "use_squash_pr_title_as_default",
}

// visible leaves out what GitHub shows to administrators of the repository only.
func visible(r *kit.Request, repo kit.Object) kit.Object {
	if !r.Actor.Can("administration", "read") {
		delete(repo, "security_and_analysis")
	}
	return repo
}

func listRepositories(r *kit.Request) (*kit.Response, error) {
	if _, ok := r.Store.Get("organization", r.Path["org"]); !ok {
		return nil, kit.NotFound()
	}
	kind := r.Query.Get("type")
	repos := stored(r, "repository", r.Path["org"], func(o kit.Object) bool {
		switch kind {
		case "public", "private":
			return o["private"] == (kind == "private")
		case "forks", "sources":
			return o["fork"] == (kind == "forks")
		}
		return true
	})
	for _, repo := range repos {
		visible(r, repo)
		for _, name := range inFullOnly {
			delete(repo, name)
		}
	}
	return kit.Page(r, newestFirst(repos, "created_at"))
}

func getRepository(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "metadata")
	if err != nil {
		return nil, err
	}
	repo, _ := r.Store.Get("repository", key)
	return kit.JSON(http.StatusOK, visible(r, r.Store.Public("repository", repo))), nil
}

// getContent has files only: a path of a folder is not found.
func getContent(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	if ref := r.Query.Get("ref"); ref != "" {
		repo, _ := r.Store.Get("repository", key)
		if ref != repo["default_branch"] { // files are stored of the default branch only
			return nil, kit.NotFound()
		}
	}
	return one(r, "file", key+"/"+r.Path["path"])
}

// getLatestRelease gives the newest one that is no draft and no prerelease.
func getLatestRelease(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	releases := newestFirst(stored(r, "release", key, func(o kit.Object) bool { return o["draft"] == false && o["prerelease"] == false }), "created_at")
	if len(releases) == 0 {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, releases[0]), nil
}

func listCommits(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	branch := r.Query.Get("sha")
	if branch == "" {
		repo, _ := r.Store.Get("repository", key)
		branch = fmt.Sprint(repo["default_branch"])
	}
	commits := stored(r, "commit", key, func(o kit.Object) bool { return o["branch"] == branch })
	if len(commits) == 0 {
		return nil, kit.NotFound()
	}
	return kit.Page(r, commits)
}

func getLicence(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	files := stored(r, "licence_file", key, nil)
	if len(files) == 0 {
		return nil, kit.NotFound()
	}
	return kit.JSON(http.StatusOK, files[0]), nil
}

func exportSBOM(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "contents")
	if err != nil {
		return nil, err
	}
	return one(r, "sbom", key+"/main")
}
