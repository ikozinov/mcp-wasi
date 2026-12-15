//go:build !wasip1

package postgres

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	pgast "github.com/bytebase/omni/pg/ast"
)

// TestASTStatementExhaustiveness ensures every statement struct in omni/pg/ast is
// explicitly mapped in pgStatementTags so omni upgrades cannot silently drift.
func TestASTStatementExhaustiveness(t *testing.T) {
	t.Parallel()

	pkg, err := build.Import("github.com/bytebase/omni/pg/ast", ".", build.FindOnly)
	if err != nil {
		t.Fatalf("locate omni/pg/ast: %v", err)
	}

	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, "parsenodes.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse parsenodes.go: %v", err)
	}

	var stmtTypes []string
	for _, decl := range fileAST.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, okSpec := spec.(*ast.TypeSpec)
			if !okSpec {
				continue
			}
			if _, isStruct := ts.Type.(*ast.StructType); !isStruct {
				continue
			}
			if strings.HasSuffix(ts.Name.Name, "Stmt") {
				stmtTypes = append(stmtTypes, ts.Name.Name)
			}
		}
	}

	if len(stmtTypes) < 80 {
		t.Fatalf("expected >= 80 *Stmt types in omni/pg/ast, found %d", len(stmtTypes))
	}

	nameToTag := buildPGTagByName(t, filepath.Join(pkg.Dir, "nodetags.go"))
	for _, name := range stmtTypes {
		tagName := "T_" + name
		tagVal, ok := nameToTag[tagName]
		if !ok {
			t.Errorf("statement type %s has no %s NodeTag in nodetags.go", name, tagName)
			continue
		}
		cat, mapped := pgStatementTags[pgast.NodeTag(tagVal)]
		if !mapped {
			t.Errorf("omni/pg/ast statement %s (%s) is NOT classified in pgStatementTags", name, tagName)
			continue
		}
		if cat == StmtRead && name != "SelectStmt" && name != "ExplainStmt" && name != "VariableShowStmt" {
			t.Errorf("unexpected statement type %s classified as StmtRead", name)
		}
	}
}

func buildPGTagByName(t *testing.T, path string) map[string]int {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := make(map[string]int)
	val := 0
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		iotaIdx := 0
		for _, spec := range gen.Specs {
			vs, okVS := spec.(*ast.ValueSpec)
			if !okVS {
				continue
			}
			for _, ident := range vs.Names {
				if ident.Name == "T_Invalid" {
					out[ident.Name] = 0
					iotaIdx++
					continue
				}
				if len(vs.Values) > 0 && iotaIdx == 1 {
					val = 2
				}
				if ident.Name != "_" {
					out[ident.Name] = val
				}
				val++
				iotaIdx++
			}
		}
	}
	return out
}
