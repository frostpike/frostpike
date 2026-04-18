# FrostPike Architecture

## Overview

FrostPike implements a defense-in-depth security model with five
independent layers. An attack must bypass ALL layers to succeed.

## Components

### 1. Prompt Firewall
...see [Firewall docs](firewall.md)

### 2. Policy Engine
...see [Policy docs](policies.md)

### 3. Tool Permission Layer
...see [Permissions docs](permissions.md)

### 4. Sandbox Runtime
...see [Sandbox docs](sandbox.md)

### 5. Telemetry & Audit
...see [Telemetry docs](telemetry.md)

## Data Flow

[TODO: mermaid diagram]

## Thread Safety

FrostPike is designed to be thread-safe. The PolicyEngine,
PermissionRegistry, and RateCounter all use appropriate locking.
