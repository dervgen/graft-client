package agent

import (
	"errors"
	"testing"

	"github.com/dervgen/graft-common/nodelabels"
)

func TestProbePlatformSDKLabels(t *testing.T) {
	fakeLookPath := func(present ...string) func(string) (string, error) {
		set := make(map[string]bool, len(present))
		for _, bin := range present {
			set[bin] = true
		}
		return func(file string) (string, error) {
			if set[file] {
				return "/usr/bin/" + file, nil
			}
			return "", errors.New("not found")
		}
	}

	darwinLabels := probePlatformSDKLabels("darwin", fakeLookPath("xcodebuild", "flutter", "sdkmanager"))
	if darwinLabels[nodelabels.Domain+"/sdk-xcode"] != "true" {
		t.Errorf("expected sdk-xcode=true on darwin, got %#v", darwinLabels)
	}
	if darwinLabels[nodelabels.Domain+"/sdk-flutter"] != "true" {
		t.Errorf("expected sdk-flutter=true on darwin, got %#v", darwinLabels)
	}
	if darwinLabels[nodelabels.Domain+"/sdk-android"] != "true" {
		t.Errorf("expected sdk-android=true via sdkmanager fallback, got %#v", darwinLabels)
	}

	linuxLabels := probePlatformSDKLabels("linux", fakeLookPath("xcodebuild", "adb", "dotnet"))
	if _, exists := linuxLabels[nodelabels.Domain+"/sdk-xcode"]; exists {
		t.Errorf("linux host must not advertise sdk-xcode: %#v", linuxLabels)
	}
	if linuxLabels[nodelabels.Domain+"/sdk-android"] != "true" {
		t.Errorf("expected sdk-android=true on linux, got %#v", linuxLabels)
	}
	if _, exists := linuxLabels[nodelabels.Domain+"/sdk-msbuild"]; exists {
		t.Errorf("linux host with only dotnet (no msbuild) must not advertise sdk-msbuild: %#v", linuxLabels)
	}

	winLabels := probePlatformSDKLabels("windows", fakeLookPath("dotnet"))
	if winLabels[nodelabels.Domain+"/sdk-msbuild"] != "true" {
		t.Errorf("expected sdk-msbuild=true on windows with dotnet, got %#v", winLabels)
	}
}
