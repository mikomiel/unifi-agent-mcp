package tools

import "github.com/mikomiel/unifi-agent-mcp/internal/policy"

func nullable(schema map[string]any) map[string]any {
	if t, ok := schema["type"].(string); ok {
		schema["type"] = []string{t, "null"}
	}
	return schema
}

func actionSchema(allowNull bool) map[string]any {
	s := objectSchema(map[string]any{
		"type": map[string]any{
			"type": "string",
			"enum": []string{"ALLOW", "BLOCK", "REJECT"},
		},
		"allowReturnTraffic": map[string]any{
			"type":        "boolean",
			"description": "Required when type is ALLOW; omit for BLOCK/REJECT.",
		},
	}, []string{"type"})
	if allowNull {
		return nullable(s)
	}
	return s
}

func ipProtocolScopeSchema(allowNull bool) map[string]any {
	protocolFilter := map[string]any{
		"type":                 []string{"object", "null"},
		"additionalProperties": false,
		"required":             []string{"type"},
		"properties": map[string]any{
			"type": map[string]any{
				"type": "string",
				"enum": []string{"NAMED_PROTOCOL", "PRESET", "PROTOCOL_NUMBER"},
			},
			"protocol": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"name"},
				"properties": map[string]any{
					"name":           map[string]any{"type": "string"},
					"typenameFilter": map[string]any{"type": "string"},
				},
			},
			"preset": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"name"},
				"properties": map[string]any{
					"name": map[string]any{"type": "string", "const": "TCP_UDP"},
				},
			},
			"protocolNumber": map[string]any{"type": "integer", "minimum": 0, "maximum": 255},
			"matchOpposite":  map[string]any{"type": "boolean"},
			"typenameFilter": map[string]any{"type": "string"},
		},
	}
	s := objectSchema(map[string]any{
		"ipVersion": map[string]any{
			"type": "string",
			"enum": []string{"IPV4", "IPV6", "IPV4_AND_IPV6"},
		},
		"protocolFilter": protocolFilter,
	}, []string{"ipVersion"})
	if allowNull {
		return nullable(s)
	}
	return s
}

func connectionStateFilterSchema() map[string]any {
	return map[string]any{
		"type": []string{"array", "null"},
		"items": map[string]any{
			"type": "string",
			"enum": []string{"NEW", "INVALID", "ESTABLISHED", "RELATED"},
		},
	}
}

func ipsecFilterSchema() map[string]any {
	return map[string]any{
		"type": []string{"string", "null"},
		"enum": []any{"MATCH_ENCRYPTED", "MATCH_NOT_ENCRYPTED", nil},
	}
}

func scheduleSchema() map[string]any {
	return map[string]any{
		"type":                 []string{"object", "null"},
		"additionalProperties": false,
		"required":             []string{"mode"},
		"properties": map[string]any{
			"mode": map[string]any{
				"type": "string",
				"enum": []string{"EVERY_DAY", "EVERY_WEEK", "ONE_TIME_ONLY", "CUSTOM"},
			},
			"repeatOnDays": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "string",
					"enum": []string{"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"},
				},
			},
			"date":      map[string]any{"type": "string"},
			"startDate": map[string]any{"type": "string"},
			"stopDate":  map[string]any{"type": "string"},
			"timeFilter": map[string]any{
				"type":                 []string{"object", "null"},
				"additionalProperties": false,
				"required":             []string{"startTime", "stopTime"},
				"properties": map[string]any{
					"startTime": map[string]any{"type": "string"},
					"stopTime":  map[string]any{"type": "string"},
				},
			},
		},
		"description": "Dates YYYY-MM-DD; timeFilter {startTime,stopTime} HH:MM (nullable on EVERY_WEEK/CUSTOM).",
	}
}

func objProp() map[string]any {
	return map[string]any{"type": "object"}
}

func policyTrafficFilterSchema(isSource bool) map[string]any {
	types := []string{
		"IP_ADDRESS",
		"NETWORK",
		"PORT",
		"VPN_SERVER",
		"IPV6_IID",
		"REGION",
		"SITE_TO_SITE_VPN_TUNNEL",
		"DOMAIN",
		"APPLICATION",
		"APPLICATION_CATEGORY",
	}
	props := map[string]any{
		"ipAddressFilter":           objProp(),
		"portFilter":                objProp(),
		"networkFilter":             objProp(),
		"vpnServerFilter":           objProp(),
		"ipv6IidFilter":             objProp(),
		"regionFilter":              objProp(),
		"siteToSiteVpnTunnelFilter": objProp(),
		"domainFilter":              objProp(),
		"applicationFilter":         objProp(),
		"applicationCategoryFilter": objProp(),
	}
	if isSource {
		types = []string{
			"IP_ADDRESS",
			"NETWORK",
			"MAC_ADDRESS",
			"PORT",
			"VPN_SERVER",
			"IPV6_IID",
			"REGION",
			"SITE_TO_SITE_VPN_TUNNEL",
			"DOMAIN",
			"APPLICATION",
			"APPLICATION_CATEGORY",
		}
		props["macAddressFilter"] = objProp()
	}
	props["type"] = map[string]any{
		"type": "string",
		"enum": types,
	}
	return map[string]any{
		"type":                 []string{"object", "null"},
		"additionalProperties": false,
		"required":             []string{"type"},
		"properties":           props,
		"description":          "Set type and matching *Filter object; portFilter may pair with IP/network/MAC/VPN filters.",
	}
}

func policySideSchema(isSource bool) map[string]any {
	return objectSchema(map[string]any{
		"zoneId":        stringIDProp("Firewall zone UUID."),
		"trafficFilter": policyTrafficFilterSchema(isSource),
	}, []string{"zoneId"})
}

func policyCreateRuleSchema(description string) map[string]any {
	s := objectSchema(map[string]any{
		"name":                  map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"description":           map[string]any{"type": []string{"string", "null"}, "maxLength": 512},
		"loggingEnabled":        map[string]any{"type": "boolean"},
		"reportFlowEnabled":     nullableBoolProp("Optional flow reporting flag; controllers default omitted/cleared to true."),
		"action":                actionSchema(false),
		"source":                policySideSchema(true),
		"destination":           policySideSchema(false),
		"ipProtocolScope":       ipProtocolScopeSchema(false),
		"connectionStateFilter": connectionStateFilterSchema(),
		"ipsecFilter":           ipsecFilterSchema(),
		"schedule":              scheduleSchema(),
	}, []string{"name", "loggingEnabled", "action", "source", "destination", "ipProtocolScope"})
	s["description"] = description
	return s
}

func policyEditSchema(description string) map[string]any {
	s := objectSchema(map[string]any{
		"name":                     map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 128},
		"description":              map[string]any{"type": []string{"string", "null"}, "maxLength": 512},
		"enabled":                  map[string]any{"type": []string{"boolean", "null"}},
		"loggingEnabled":           map[string]any{"type": []string{"boolean", "null"}},
		"reportFlowEnabled":        nullableBoolProp("Set false to disable; omitted/cleared defaults to true."),
		"action":                   actionSchema(true),
		"ipProtocolScope":          ipProtocolScopeSchema(true),
		"connectionStateFilter":    connectionStateFilterSchema(),
		"ipsecFilter":              ipsecFilterSchema(),
		"schedule":                 scheduleSchema(),
		"sourceTrafficFilter":      policyTrafficFilterSchema(true),
		"destinationTrafficFilter": policyTrafficFilterSchema(false),
		"clear": map[string]any{
			"type": []string{"array", "null"},
			"items": map[string]any{
				"type": "string",
				"enum": []string{
					"description",
					"connectionStateFilter",
					"ipsecFilter",
					"schedule",
					"sourceTrafficFilter",
					"destinationTrafficFilter",
					"reportFlowEnabled",
				},
			},
			"description": "Fields to clear (disjoint from replaced fields).",
		},
	}, nil)
	s["description"] = description
	return s
}

func trafficListBodySchema(description string) map[string]any {
	s := objectSchema(map[string]any{
		"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"type": map[string]any{
			"type": "string",
			"enum": []string{"PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES"},
		},
		"items": map[string]any{
			"type":     "array",
			"minItems": 1,
			"maxItems": policy.MaxListItems,
			"items": objectSchema(map[string]any{
				"type": map[string]any{
					"type": "string",
					"enum": []string{"PORT_NUMBER", "PORT_NUMBER_RANGE", "IP_ADDRESS", "SUBNET", "IP_ADDRESS_RANGE"},
				},
				"value": map[string]any{"type": []string{"integer", "string"}},
				"start": map[string]any{"type": []string{"integer", "string"}},
				"stop":  map[string]any{"type": []string{"integer", "string"}},
			}, []string{"type"}),
			"description": "1-2000 list items; IPV6_ADDRESSES forbids IP_ADDRESS_RANGE.",
		},
	}, []string{"name", "type", "items"})
	s["description"] = description
	return s
}
