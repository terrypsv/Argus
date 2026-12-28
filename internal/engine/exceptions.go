package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/terrypsv/Argus/internal/fichier"
	"github.com/terrypsv/Argus/internal/model"
)

// DateLayout is the date format used in the exception file.
const DateLayout = "2006-01-02"

// Exception records a finding the operator has reviewed and knowingly accepted.
//
// Silently suppressing findings is how audit tools rot into decoration, so an
// exception is deliberately expensive: it must carry a reason and an author,
// it is dated, and it can be given an expiry so that "temporary" acceptances
// do not quietly become permanent.
type Exception struct {
	ID         string `json:"id"`
	Reason     string `json:"reason"`
	AcceptedBy string `json:"accepted_by,omitempty"`
	AcceptedAt string `json:"accepted_at,omitempty"`
	Expires    string `json:"expires,omitempty"` // YYYY-MM-DD; empty means never
}

// ExceptionFile is the on-disk format.
type ExceptionFile struct {
	Exceptions []Exception `json:"exceptions"`
}

// Expired reports whether the exception is past its expiry date. An unparsable
// date is treated as never expiring rather than silently dropped, so a typo
// cannot make an acceptance vanish without a word.
func (e Exception) Expired(now time.Time) bool {
	if e.Expires == "" {
		return false
	}
	t, err := time.Parse(DateLayout, e.Expires)
	if err != nil {
		return false
	}
	return now.After(t.AddDate(0, 0, 1))
}

// LoadExceptions reads the exception file. A missing file is not an error.
func LoadExceptions(path string) (ExceptionFile, error) {
	var ef ExceptionFile
	if path == "" {
		return ef, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ef, nil
		}
		return ef, err
	}
	if err := json.Unmarshal(raw, &ef); err != nil {
		return ef, fmt.Errorf("%s: %w", path, err)
	}
	return ef, nil
}

// SaveExceptions writes the file back, pretty-printed so it stays reviewable
// in a pull request.
func SaveExceptions(path string, ef ExceptionFile) error {
	raw, err := json.MarshalIndent(ef, "", "  ")
	if err != nil {
		return err
	}
	// Lisible par tous: une analyse lancée sous un autre compte doit connaître les
	// décisions prises.
	return fichier.Ecrire(path, fichier.Options{Mode: 0o644}, func(w io.Writer) error {
		_, err := w.Write(append(raw, '\n'))
		return err
	})
}

// AddException inserts an exception, replacing any existing one with the same ID.
func AddException(path string, e Exception) error {
	ef, err := LoadExceptions(path)
	if err != nil {
		return err
	}
	for i := range ef.Exceptions {
		if strings.EqualFold(ef.Exceptions[i].ID, e.ID) {
			ef.Exceptions[i] = e
			return SaveExceptions(path, ef)
		}
	}
	ef.Exceptions = append(ef.Exceptions, e)
	return SaveExceptions(path, ef)
}

// RemoveException deletes the exception with the given ID. A security decision
// must be as easy to revoke as it was to take. Reports whether one was found.
func RemoveException(path, id string) (bool, error) {
	ef, err := LoadExceptions(path)
	if err != nil {
		return false, err
	}
	var kept []Exception
	found := false
	for _, e := range ef.Exceptions {
		if strings.EqualFold(strings.TrimSpace(e.ID), strings.TrimSpace(id)) {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return false, nil
	}
	ef.Exceptions = kept
	return true, SaveExceptions(path, ef)
}

// applyExceptions tags accepted findings in place. Severity and Passed are
// deliberately left untouched: the finding keeps its real weight so the report
// can still show what it costs, and scoring simply skips anything carrying an
// Accepted reason. Nothing is hidden - only acknowledged.
func applyExceptions(findings []model.Finding, ef ExceptionFile, now time.Time) (suppressed int, expired []string) {
	if len(ef.Exceptions) == 0 {
		return 0, nil
	}
	active := map[string]Exception{}
	for _, e := range ef.Exceptions {
		if strings.TrimSpace(e.ID) == "" {
			continue
		}
		if e.Expired(now) {
			expired = append(expired, e.ID)
			continue
		}
		active[strings.ToUpper(strings.TrimSpace(e.ID))] = e
	}
	for i := range findings {
		f := &findings[i]
		if f.Passed || f.Severity == model.SevInfo {
			continue
		}
		e, ok := active[strings.ToUpper(f.ID)]
		if !ok {
			continue
		}
		f.Accepted = e.Reason
		suppressed++
	}
	return suppressed, expired
}
