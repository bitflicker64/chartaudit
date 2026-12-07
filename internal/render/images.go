package render

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// Image is one image and everything in the chart that runs it.
type Image struct {
	Ref    string   `json:"ref"`
	UsedBy []string `json:"usedBy"`
}

// I only decode the handful of fields I need instead of pulling in the full
// Kubernetes API types.
type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type podSpec struct {
	Containers          []container `json:"containers"`
	InitContainers      []container `json:"initContainers"`
	EphemeralContainers []container `json:"ephemeralContainers"`
}

type meta struct {
	Name string `json:"name"`
}

type object struct {
	Kind     string `json:"kind"`
	Metadata meta   `json:"metadata"`
}

type podObject struct {
	Spec podSpec `json:"spec"`
}

type templated struct {
	Spec struct {
		Template podObject `json:"template"`
	} `json:"spec"`
}

type cronJob struct {
	Spec struct {
		JobTemplate templated `json:"jobTemplate"`
	} `json:"spec"`
}

type list struct {
	Items []any `json:"items"`
}

// Images reads a rendered manifest and returns each image once, sorted, so two
// runs of the same chart print the same thing.
func Images(manifest string) ([]Image, error) {
	found := map[string][]string{}
	r := utilyaml.NewYAMLReader(bufio.NewReader(strings.NewReader(manifest)))
	for {
		doc, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		if err := collect(doc, found); err != nil {
			return nil, err
		}
	}

	images := make([]Image, 0, len(found))
	for ref, users := range found {
		sort.Strings(users)
		images = append(images, Image{Ref: ref, UsedBy: slices.Compact(users)})
	}
	sort.Slice(images, func(i, j int) bool { return images[i].Ref < images[j].Ref })
	return images, nil
}

// collect adds one document's images to found. The pod spec sits at a different
// depth for each kind, which is all the switch is about.
func collect(doc []byte, found map[string][]string) error {
	var obj object
	if err := yaml.Unmarshal(doc, &obj); err != nil {
		return fmt.Errorf("parse rendered manifest: %w", err)
	}

	var spec podSpec
	var err error
	switch obj.Kind {
	case "Pod":
		var p podObject
		err = yaml.Unmarshal(doc, &p)
		spec = p.Spec
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		var t templated
		err = yaml.Unmarshal(doc, &t)
		spec = t.Spec.Template.Spec
	case "CronJob":
		var c cronJob
		err = yaml.Unmarshal(doc, &c)
		spec = c.Spec.JobTemplate.Spec.Template.Spec
	case "List":
		var l list
		if err := yaml.Unmarshal(doc, &l); err != nil {
			return fmt.Errorf("parse List: %w", err)
		}
		for _, item := range l.Items {
			b, err := yaml.Marshal(item)
			if err != nil {
				return err
			}
			if err := collect(b, found); err != nil {
				return err
			}
		}
		return nil
	default:
		// Services, ConfigMaps and friends don't run anything.
		return nil
	}
	if err != nil {
		return fmt.Errorf("parse %s/%s: %w", obj.Kind, obj.Metadata.Name, err)
	}

	owner := obj.Kind + "/" + obj.Metadata.Name
	for _, group := range [][]container{spec.InitContainers, spec.Containers, spec.EphemeralContainers} {
		for _, c := range group {
			if image := strings.TrimSpace(c.Image); image != "" {
				found[image] = append(found[image], owner)
			}
		}
	}
	return nil
}
