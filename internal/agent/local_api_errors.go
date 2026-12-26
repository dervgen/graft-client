package agent

import (
	"net/http"

	solumerrors "github.com/dervgen/solum/core/errors"
)

func writeLocalAPIError(w http.ResponseWriter, status int, code, message string) {
	solumerrors.WriteCodeHTTP(w, status, code, message, nil, "")
}
