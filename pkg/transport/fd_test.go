package transport

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFDURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		rawURL    string
		allowPath bool
		wantFD    uintptr
		wantErr   bool
	}{
		{
			name:   "valid fd 3",
			rawURL: "fd://3",
			wantFD: 3,
		},
		{
			name:   "valid fd 0",
			rawURL: "fd://0",
			wantFD: 0,
		},
		{
			name:      "valid fd with path when allowed",
			rawURL:    "fd://4/connect",
			allowPath: true,
			wantFD:    4,
		},
		{
			name:      "path rejected when disallowed",
			rawURL:    "fd://4/connect",
			allowPath: false,
			wantErr:   true,
		},
		{
			name:    "trailing slash rejected when path disallowed",
			rawURL:  "fd://3/",
			wantErr: true,
		},
		{
			name:    "empty host",
			rawURL:  "fd://",
			wantErr: true,
		},
		{
			name:    "triple slash path instead of host",
			rawURL:  "fd:///3",
			wantErr: true,
		},
		{
			name:    "opaque form without slashes",
			rawURL:  "fd:3",
			wantErr: true,
		},
		{
			name:    "negative fd",
			rawURL:  "fd://-1",
			wantErr: true,
		},
		{
			name:    "plus sign prefix",
			rawURL:  "fd://+3",
			wantErr: true,
		},
		{
			name:    "non-numeric fd",
			rawURL:  "fd://abc",
			wantErr: true,
		},
		{
			name:    "port rejected",
			rawURL:  "fd://3:80",
			wantErr: true,
		},
		{
			name:    "userinfo rejected",
			rawURL:  "fd://user@3",
			wantErr: true,
		},
		{
			name:    "query rejected",
			rawURL:  "fd://3?foo=bar",
			wantErr: true,
		},
		{
			name:    "empty query rejected",
			rawURL:  "fd://3?",
			wantErr: true,
		},
		{
			name:    "fragment rejected",
			rawURL:  "fd://3#frag",
			wantErr: true,
		},
		{
			name:    "overflow above MaxInt32",
			rawURL:  "fd://2147483648",
			wantErr: true,
		},
		{
			name:    "wrong scheme",
			rawURL:  "tcp://3",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tc.rawURL)
			require.NoError(t, err)
			got, err := parseFDURL(u, tc.allowPath)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantFD, got)
		})
	}
}

func TestListenFDInvalidURL(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{
		"fd://",
		"fd://-1",
		"fd://abc",
		"fd://3/extra",
		"fd://3:80",
		"fd:///3",
		"fd:3",
	} {
		t.Run(endpoint, func(t *testing.T) {
			t.Parallel()
			ln, err := Listen(endpoint)
			require.Error(t, err)
			assert.Nil(t, ln)
		})
	}
}
