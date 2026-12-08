package gitexec

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"w3panel/internal/module"
)

// Serve : « w3panel-root module git run » : demande sur stdin, compte relu par root,
// réponse JSON sur stdout. Demande ou compte refusés : module.RootRefused, rien n'est lancé.
// Échec réseau ou de git : réponse avec Failure (code 0).
func Serve(ctx context.Context, h module.RootHost, o Ops, stdin io.Reader, stdout io.Writer) (int, error) {
	req, err := ReadRequest(stdin)
	if err != nil {
		return code(err), err
	}
	resp, err := o.Serve(ctx, h, req)
	var f *Failure
	if errors.As(err, &f) {
		resp, err = &Response{Failure: f}, nil
	}
	if err != nil {
		return code(err), err
	}
	return 0, json.NewEncoder(stdout).Encode(resp)
}

func code(err error) int {
	if errors.Is(err, ErrRefused) || errors.Is(err, errNoHost) {
		return module.RootRefused
	}
	return 1
}
