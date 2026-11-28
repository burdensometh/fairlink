package control

import (
	"fmt"
	"sort"
	"time"

	"fairlink/classify"
	"fairlink/pacer"
	"fairlink/queues"
	"fairlink/scheduler"
)

const (
	ConfigVersion  = 1
	MaxConfigBytes = 1 << 20
	MaxGroups      = 64
)

type Group struct {
	Name string     `json:"name"`
	Rate pacer.Spec `json:"rate"`
}

type Class struct {
	classify.FlowClass
	Rate    pacer.Spec    `json:"rate"`
	Queue   queues.Policy `json:"queue"`
	Quantum int           `json:"quantum"`
}

type Config struct {
	Version         int               `json:"version"`
	DefaultClass    string            `json:"default_class"`
	GlobalQueue     queues.Limits     `json:"global_queue"`
	Root            pacer.Spec        `json:"root"`
	Groups          []Group           `json:"groups"`
	Classes         []Class           `json:"classes"`
	Rules           []classify.Rule   `json:"rules"`
	Scheduler       scheduler.Options `json:"scheduler"`
	AdmissionWaitMS int               `json:"admission_wait_ms"`
}

type compiledConfig struct {
	config   Config
	table    *classify.Table
	policies map[string]queues.Policy
	topology pacer.Topology
	classes  []scheduler.Class
	byName   map[string]classify.FlowClass
	wait     time.Duration
}

func (c Config) validateHeader() error {
	if c.Version != ConfigVersion {
		return fmt.Errorf("unsupported QoS config version %d", c.Version)
	}
	if c.AdmissionWaitMS < 1 || c.AdmissionWaitMS > 5_000 {
		return fmt.Errorf("admission_wait_ms must be between 1 and 5000")
	}
	if len(c.Groups) == 0 || len(c.Groups) > MaxGroups {
		return fmt.Errorf("group count must be between 1 and %d", MaxGroups)
	}
	if len(c.Classes) == 0 || len(c.Classes) > classify.MaxClasses {
		return fmt.Errorf("class count must be between 1 and %d", classify.MaxClasses)
	}
	if err := c.GlobalQueue.Validate(); err != nil {
		return fmt.Errorf("global queue: %w", err)
	}
	if err := c.Scheduler.Validate(); err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}
	return validateRate("root", c.Root)
}

func validateRate(name string, rate pacer.Spec) error {
	if err := rate.Validate(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if rate.BurstBytes+rate.DebtBytes < classify.MaxPacketBytes {
		return fmt.Errorf("%s: burst plus debt must hold a %d-byte frame", name, classify.MaxPacketBytes)
	}
	return nil
}

func (c Config) Check() error {
	_, err := c.compile(1)
	return err
}

func (c Config) compile(generation uint64) (*compiledConfig, error) {
	if err := c.validateHeader(); err != nil {
		return nil, err
	}
	groupRates := make(map[string]pacer.Spec, len(c.Groups))
	for _, entry := range c.Groups {
		name := entry.Name
		if !classify.ValidName(name) {
			return nil, fmt.Errorf("invalid group name %q", name)
		}
		if _, found := groupRates[name]; found {
			return nil, fmt.Errorf("duplicate group %q", name)
		}
		if err := validateRate("group "+name, entry.Rate); err != nil {
			return nil, err
		}
		groupRates[name] = entry.Rate
	}

	config := &compiledConfig{
		config:   c.clone(),
		policies: make(map[string]queues.Policy, len(c.Classes)),
		topology: pacer.Topology{Root: c.Root, Groups: groupRates, Classes: make(map[string]pacer.ClassBudget, len(c.Classes))},
		classes:  make([]scheduler.Class, 0, len(c.Classes)),
		byName:   make(map[string]classify.FlowClass, len(c.Classes)),
		wait:     time.Duration(c.AdmissionWaitMS) * time.Millisecond,
	}

	reservedPackets, reservedBytes := 0, 0
	routes := make([]classify.FlowClass, 0, len(c.Classes))
	for _, entry := range c.Classes {
		if err := config.addClass(entry); err != nil {
			return nil, err
		}
		if entry.Queue.Reserved != nil {
			reservedPackets += entry.Queue.Reserved.Packets
			reservedBytes += entry.Queue.Reserved.Bytes
		}
		routes = append(routes, entry.FlowClass)
	}
	if reservedPackets > c.GlobalQueue.Packets || reservedBytes > c.GlobalQueue.Bytes {
		return nil, fmt.Errorf("queue reservations total %d packets / %d bytes and exceed global_queue %d packets / %d bytes",
			reservedPackets, reservedBytes, c.GlobalQueue.Packets, c.GlobalQueue.Bytes)
	}
	table, err := classify.Compile(generation, routes, c.Rules, c.DefaultClass)
	if err != nil {
		return nil, err
	}
	config.table = table
	return config, nil
}

func (c *compiledConfig) addClass(entry Class) error {
	name := entry.Name
	if err := entry.FlowClass.Validate(); err != nil {
		return err
	}
	if _, exists := c.byName[name]; exists {
		return fmt.Errorf("duplicate class %q", name)
	}
	if _, exists := c.topology.Groups[entry.Group]; !exists {
		return fmt.Errorf("class %q uses unknown group %q", name, entry.Group)
	}
	if err := validateRate("class "+name, entry.Rate); err != nil {
		return err
	}
	if err := entry.Queue.Validate(); err != nil {
		return fmt.Errorf("class %q: %w", name, err)
	}
	if entry.Quantum < scheduler.MinQuantum || entry.Quantum > scheduler.MaxQuantum {
		return fmt.Errorf("class %q quantum must be between %d and %d", name, scheduler.MinQuantum, scheduler.MaxQuantum)
	}
	c.policies[name] = entry.Queue
	c.topology.Classes[name] = pacer.ClassBudget{Group: entry.Group, Spec: entry.Rate}
	c.classes = append(c.classes, scheduler.Class{FlowClass: entry.FlowClass, Quantum: entry.Quantum})
	c.byName[name] = entry.FlowClass
	return nil
}

func (c Config) clone() Config {
	c.Groups = append([]Group{}, c.Groups...)
	c.Classes = append([]Class{}, c.Classes...)
	c.Rules = append([]classify.Rule{}, c.Rules...)
	for i := range c.Rules {
		if c.Rules[i].Mark != nil {
			mark := *c.Rules[i].Mark
			c.Rules[i].Mark = &mark
		}
	}
	return c
}

func (c Config) canonical() Config {
	c = c.clone()
	sort.Slice(c.Groups, func(i, j int) bool { return c.Groups[i].Name < c.Groups[j].Name })
	sort.Slice(c.Classes, func(i, j int) bool { return c.Classes[i].Name < c.Classes[j].Name })
	return c
}
