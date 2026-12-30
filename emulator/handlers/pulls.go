package handlers

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
)

// inState says whether an issue or a pull request has the state that a list asks for. Without one that is open.
func inState(r *kit.Request, o kit.Object) bool {
	state := cmp.Or(r.Query.Get("state"), "open")
	return state == "all" || state == o["state"]
}

func listPulls(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "pull_requests")
	if err != nil {
		return nil, err
	}
	pulls := newestFirst(stored(r, "pull", key, func(o kit.Object) bool { return inState(r, o) }), "created_at")
	return kit.Page(r, pulls)
}

func listReviews(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "pull_requests")
	if err != nil {
		return nil, err
	}
	pull := key + "/" + r.Path["pull_number"]
	if _, ok := r.Store.Get("pull", pull); !ok {
		return nil, kit.NotFound()
	}
	return kit.Page(r, stored(r, "review", pull, nil))
}

// listIssues has the pull requests among the issues, as GitHub does.
func listIssues(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "issues")
	if err != nil {
		return nil, err
	}
	since := r.Query.Get("since")
	issues := stored(r, "issue", key, func(o kit.Object) bool { return inState(r, o) && (since == "" || fmt.Sprint(o["updated_at"]) >= since) })
	by := map[string]string{"updated": "updated_at", "comments": "comments"}[r.Query.Get("sort")]
	newestFirst(issues, cmp.Or(by, "created_at"))
	if r.Query.Get("direction") == "asc" {
		slices.Reverse(issues)
	}
	return kit.Page(r, issues)
}

func listIssueComments(r *kit.Request) (*kit.Response, error) {
	key, err := repository(r, "issues")
	if err != nil {
		return nil, err
	}
	issue := key + "/" + r.Path["issue_number"]
	if _, ok := r.Store.Get("issue", issue); !ok {
		return nil, kit.NotFound()
	}
	since := r.Query.Get("since")
	return kit.Page(r, stored(r, "issue_comment", issue, func(o kit.Object) bool { return since == "" || fmt.Sprint(o["updated_at"]) >= since }))
}

// node finds a pull request or a thread by the id that GraphQL and the REST API have for it.
func node(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	for _, kind := range []struct{ resource, id, typename string }{{"pull", "node_id", "PullRequest"}, {"thread", "id", "PullRequestReviewThread"}} {
		_, key, _ := kit.ReadNodeID(fmt.Sprint(args["id"]))
		o, ok := r.Store.Get(kind.resource, key)
		if !ok || o[kind.id] != args["id"] {
			continue
		}
		if !r.Actor.Can("pull_requests", "read") {
			return nil, kit.FieldError("Resource not accessible by personal access token", map[string]any{"type": "FORBIDDEN"})
		}
		if kind.resource == "pull" {
			o = kit.Object{"id": o["node_id"], "number": o["number"], "title": o["title"]}
		}
		o["__typename"], o["key"] = kind.typename, key
		return o, nil
	}
	return nil, kit.FieldError(fmt.Sprintf("Could not resolve to a node with the global id of '%s'.", args["id"]), map[string]any{"type": "NOT_FOUND"})
}

// nodes finds the sizes of pull requests by their ids, at most 100 as at GitHub.
func nodes(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	ids, _ := args["ids"].([]any)
	if len(ids) > 100 {
		return nil, kit.FieldError(fmt.Sprintf("You may not provide more than 100 node ids; you provided %d.", len(ids)), map[string]any{"type": "ARGUMENT_LIMIT"})
	}
	if !r.Actor.Can("pull_requests", "read") {
		return nil, kit.FieldError("Resource not accessible by personal access token", map[string]any{"type": "FORBIDDEN"})
	}
	out := make([]kit.Object, 0, len(ids))
	for _, id := range ids {
		_, key, _ := kit.ReadNodeID(fmt.Sprint(id))
		sizes := r.Store.List("pull_size", path.Dir(key))
		i := slices.IndexFunc(sizes, func(o kit.Object) bool { return o["id"] == id })
		if i < 0 {
			return nil, kit.FieldError(fmt.Sprintf("Could not resolve to a node with the global id of '%s'.", id), map[string]any{"type": "NOT_FOUND"})
		}
		sizes[i]["__typename"] = "PullRequest"
		out = append(out, sizes[i])
	}
	return out, nil
}

// bounded wants the size of a page, which GitHub does of every connection, and no schema says.
func bounded(field string, args map[string]any) error {
	if args["first"] == nil && args["last"] == nil {
		return kit.FieldError("You must provide a `first` or `last` value to properly paginate the `"+field+"` connection.", map[string]any{"type": "MISSING_PAGINATION_BOUNDARIES"})
	}
	for _, name := range []string{"first", "last"} {
		if n, _ := args[name].(int); n > 100 {
			return kit.FieldError(fmt.Sprintf("Requesting %d records on the `%s` connection exceeds the `%s` limit of 100 records.", n, field, name), map[string]any{"type": "EXCESSIVE_PAGINATION"})
		}
	}
	return nil
}

// children lists the objects below another one, each with its own key for the fields below it.
func children(r *kit.Request, resource, parent string) []kit.Object {
	objects := r.Store.List(resource, parent)
	for _, o := range objects {
		o["key"] = parent + "/" + fmt.Sprint(o["n"])
	}
	return objects
}

func reviewThreads(r *kit.Request, pull kit.Object, args map[string]any) (any, error) {
	if err := bounded("reviewThreads", args); err != nil {
		return nil, err
	}
	return gql.Connection(children(r, "thread", pull["key"].(string)), args)
}

func threadComments(r *kit.Request, thread kit.Object, args map[string]any) (any, error) {
	if err := bounded("comments", args); err != nil {
		return nil, err
	}
	return gql.Connection(children(r, "thread_comment", thread["key"].(string)), args)
}

func commentAuthor(_ *kit.Request, comment kit.Object, _ map[string]any) (any, error) {
	return kit.Object{"__typename": "User", "login": comment["login"]}, nil
}

func commentReplyTo(r *kit.Request, comment kit.Object, _ map[string]any) (any, error) {
	if comment["answers"] == nil {
		return nil, nil
	}
	return related(r, "thread_comment", above(comment, 1)+"/"+fmt.Sprint(comment["answers"]), "id")
}

func commentReview(r *kit.Request, comment kit.Object, _ map[string]any) (any, error) {
	return related(r, "review", above(comment, 2)+"/"+fmt.Sprint(comment["review"]), "node_id")
}

// above is the key of the object that many levels above another one.
func above(o kit.Object, levels int) string {
	parts := strings.Split(o["key"].(string), "/")
	return strings.Join(parts[:len(parts)-levels], "/")
}

func related(r *kit.Request, resource, key, id string) (any, error) {
	o, ok := r.Store.Get(resource, key)
	if !ok {
		return nil, fmt.Errorf("the scenario names a %s that it does not have: %s", resource, key)
	}
	return kit.Object{"id": o[id]}, nil
}
