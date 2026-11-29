package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"go.yaml.in/yaml/v3"
)

// Runtime-policy YAML loading is the only place the engine is allowed to use
// a YAML library (read-only comparison of the running OpenClash config). The
// library is never used for secrets.yaml parsing and never re-serialises a
// template. Every entry point is fail-closed: 4 MiB input cap, bounded alias
// expansion and no partial documents.

const (
	// MaxRuntimePolicyBytes is the hard input ceiling for runtime configs.
	MaxRuntimePolicyBytes = 4 << 20
	// MaxYAMLAliases caps anchor/alias use to defeat alias bombs.
	MaxYAMLAliases = 64
)

// ErrRuntimePolicyTooLarge is returned for oversized runtime configs.
var ErrRuntimePolicyTooLarge = fmt.Errorf("运行态配置超过 %d MiB 安全上限", MaxRuntimePolicyBytes>>20)

// LoadRuntimePolicyFile reads and parses a runtime OpenClash YAML config with
// all safety limits applied. It returns the document root node.
func LoadRuntimePolicyFile(path string) (*yaml.Node, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxRuntimePolicyBytes+1))
	if err != nil {
		return nil, err
	}
	return ParseRuntimePolicy(data)
}

// ParseRuntimePolicy parses already-read runtime YAML bytes with the same
// limits. Alias expansion is guarded by the yaml/v3 decoder and additionally
// capped after decode so a document with an excessive number of aliases is
// rejected even when expansion itself stays linear.
func ParseRuntimePolicy(data []byte) (*yaml.Node, error) {
	return ParseRuntimePolicyWithLimit(data, MaxRuntimePolicyBytes)
}

// ParseRuntimePolicyWithLimit is the single bounded yaml/v3 entry point. The
// only allowed variation is the byte ceiling: runtime policy documents use the
// approved 4 MiB cap, while auxiliary provider files keep the Ruby reference's
// 10 MiB cap. The 64-alias ceiling always applies.
func ParseRuntimePolicyWithLimit(data []byte, maxBytes int) (*yaml.Node, error) {
	if len(data) > maxBytes {
		if maxBytes == MaxRuntimePolicyBytes {
			return nil, ErrRuntimePolicyTooLarge
		}
		return nil, fmt.Errorf("运行态配置超过 %d MiB 安全上限", maxBytes>>20)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("运行态配置为空")
		}
		return nil, err
	}
	aliases := countYAMLAliases(&root)
	if aliases > MaxYAMLAliases {
		return nil, fmt.Errorf("运行态配置 YAML 别名数量超限: %d > %d", aliases, MaxYAMLAliases)
	}
	if root.Kind == 0 {
		return nil, errors.New("运行态配置为空")
	}
	return &root, nil
}

func countYAMLAliases(node *yaml.Node) int {
	if node == nil {
		return 0
	}
	n := 0
	if node.Kind == yaml.AliasNode {
		n++
	}
	for _, child := range node.Content {
		n += countYAMLAliases(child)
	}
	return n
}

// RuntimePolicyRootMap returns the top-level mapping node, or an error when
// the document is not a single mapping.
func RuntimePolicyRootMap(root *yaml.Node) (*yaml.Node, error) {
	if root == nil || len(root.Content) == 0 {
		return nil, errors.New("运行态配置为空文档")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, errors.New("运行态配置根节点不是映射")
	}
	return doc, nil
}
