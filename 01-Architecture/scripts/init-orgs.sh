#!/usr/bin/env bash
# =============================================================================
# SUPERSEDED - kept as a reference implementation only.
# The multi-organisation bootstrap is now performed by DARK-TISP
# (DARK-TISP/darktisp/bootstrap/misp.py, run automatically by "dark-tisp up"),
# which uses the documented MISP REST endpoints (/admin/organisations/edit,
# /servers/serverSettingsEdit, /auth_keys/add), least-privilege API keys and is
# idempotent. The official MISP image does not execute docker-entrypoint-init.d
# hooks, so this script is no longer mounted by docker-compose.yml.
# =============================================================================
# init-orgs.sh  –  MISP multi-organisation bootstrapper
# Originally designed to run inside the tisp-misp container as an init hook.
#
# Creates:
#   Org A – FinCorp SOC       (host/admin org, pre-exists as default)
#   Org B – TelcoGuard SOC    (partner, trust=3, TLP:GREEN sharing)
#   Org C – External Guest    (restricted, trust=1, TLP:WHITE only)
#
# Also:
#   - Enables Org B↔C sync via MISP push/pull feeds (local simulation)
#   - Creates one Analyst user per org with appropriate roles
#   - Sets platform-wide TLP defaults and sharing group
# =============================================================================
set -euo pipefail

MISP_URL="http://localhost"
ADMIN_EMAIL="${MISP_ADMIN_EMAIL:-admin@tisp.local}"
ADMIN_PASS="${MISP_ADMIN_PASSWORD:-admin}"

log() { echo "[init-orgs] $(date -u +%T) $*"; }

# ---------------------------------------------------------------------------
# Wait for MISP to become available (called after entrypoint brings up PHP-FPM)
# ---------------------------------------------------------------------------
wait_for_misp() {
    local max=60 count=0
    log "Waiting for MISP login endpoint..."
    until curl -fs "${MISP_URL}/users/login" -o /dev/null; do
        count=$((count + 1))
        if [ "$count" -ge "$max" ]; then
            log "ERROR: MISP did not become ready after ${max} attempts. Aborting."
            exit 1
        fi
        sleep 5
    done
    log "MISP is ready."
}

# ---------------------------------------------------------------------------
# Obtain API key for the admin account using form-based login
# ---------------------------------------------------------------------------
get_admin_api_key() {
    local cookie_jar
    cookie_jar=$(mktemp)

    # Step 1 – obtain CSRF token
    local login_page
    login_page=$(curl -fs -c "$cookie_jar" "${MISP_URL}/users/login")
    local csrf_token
    csrf_token=$(echo "$login_page" \
        | grep -oP '(?<=name="_Token\[key\]" value=")[^"]+' | head -1)

    # Step 2 – authenticate
    curl -fsS -b "$cookie_jar" -c "$cookie_jar" \
        -X POST "${MISP_URL}/users/login" \
        --data-urlencode "data[User][email]=${ADMIN_EMAIL}" \
        --data-urlencode "data[User][password]=${ADMIN_PASS}" \
        --data-urlencode "_Token[key]=${csrf_token}" \
        -o /dev/null

    # Step 3 – retrieve the authkey
    local auth_key
    auth_key=$(curl -fsS -b "$cookie_jar" \
        "${MISP_URL}/users/view/me.json" \
        | python3 -c "import sys,json; print(json.load(sys.stdin)['User']['authkey'])")

    rm -f "$cookie_jar"
    echo "$auth_key"
}

# ---------------------------------------------------------------------------
# Generic MISP API call helper
# ---------------------------------------------------------------------------
misp_api() {
    local method="$1" endpoint="$2" payload="${3:-}"
    curl -fsS \
        -X "$method" \
        -H "Authorization: ${API_KEY}" \
        -H "Accept: application/json" \
        -H "Content-Type: application/json" \
        "${MISP_URL}${endpoint}" \
        ${payload:+--data "$payload"}
}

# ---------------------------------------------------------------------------
# Create an organisation
# Returns the new org's numeric ID
# ---------------------------------------------------------------------------
create_org() {
    local name="$1" uuid="$2" description="$3" sector="$4" country="$5" trust="$6"
    log "Creating organisation: ${name}"
    local response
    response=$(misp_api POST /organisations/add "$(cat <<JSON
{
    "Organisation": {
        "name": "${name}",
        "uuid": "${uuid}",
        "description": "${description}",
        "sector": "${sector}",
        "country": "${country}",
        "trusted": true,
        "local": true
    }
}
JSON
)")
    echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin)['Organisation']['id'])"
}

# ---------------------------------------------------------------------------
# Create an analyst user in a given org
# ---------------------------------------------------------------------------
create_user() {
    local email="$1" password="$2" org_id="$3" role_id="$4"
    log "Creating user: ${email} in org ${org_id}"
    misp_api POST /admin/users/add "$(cat <<JSON
{
    "User": {
        "email": "${email}",
        "password": "${password}",
        "confirm_password": "${password}",
        "org_id": ${org_id},
        "role_id": ${role_id},
        "termsaccepted": true,
        "change_pw": false
    }
}
JSON
)" > /dev/null
}

# ---------------------------------------------------------------------------
# Create a sharing group for multi-org controlled sharing
# ---------------------------------------------------------------------------
create_sharing_group() {
    local name="$1" description="$2"
    log "Creating sharing group: ${name}"
    misp_api POST /sharing_groups/add "$(cat <<JSON
{
    "SharingGroup": {
        "name": "${name}",
        "description": "${description}",
        "releasability": "TISP Member Organisations",
        "active": true,
        "local": true,
        "roaming": false
    }
}
JSON
)" | python3 -c "import sys,json; print(json.load(sys.stdin)['SharingGroup']['id'])"
}

# ---------------------------------------------------------------------------
# Add an organisation to a sharing group
# ---------------------------------------------------------------------------
add_org_to_sharing_group() {
    local sg_id="$1" org_id="$2" can_extend="$3"
    misp_api POST "/sharing_groups/addOrg/${sg_id}/${org_id}" \
        "{\"extend\": ${can_extend}}" > /dev/null
}

# ---------------------------------------------------------------------------
# Configure MISP global settings via /server/serverSettings/saveSettings
# ---------------------------------------------------------------------------
set_misp_setting() {
    local setting="$1" value="$2"
    misp_api POST /servers/serverSettingsSaveSettings \
        "{\"${setting}\": \"${value}\"}" > /dev/null || true
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    wait_for_misp

    log "Obtaining admin API key..."
    API_KEY=$(get_admin_api_key)
    export API_KEY
    log "API key obtained."

    # ---- Rename default Org 1 to Org A ----
    log "Renaming default host organisation to 'FinCorp SOC'..."
    misp_api PUT /organisations/edit/1 "$(cat <<JSON
{
    "Organisation": {
        "name": "FinCorp SOC",
        "description": "Primary CTI hub - Financial sector SOC (Org A, host)",
        "sector": "Finance",
        "country": "GB",
        "uuid": "af895f4a-0001-4000-8000-fincorp000001"
    }
}
JSON
)" > /dev/null

    # ---- Create Org B – TelcoGuard SOC ----
    ORG_B_ID=$(create_org \
        "TelcoGuard SOC" \
        "af895f4a-0002-4000-8000-telcoguard0002" \
        "Telecommunications sector SOC – partner sharing tier" \
        "Telecommunications" \
        "DE" \
        "3")

    # ---- Create Org C – External Guest ----
    ORG_C_ID=$(create_org \
        "External Guest" \
        "af895f4a-0003-4000-8000-extguest00003" \
        "External read-only consumer – TLP:WHITE events only" \
        "Other" \
        "US" \
        "1")

    log "Org B ID=${ORG_B_ID}  Org C ID=${ORG_C_ID}"

    # MISP Role IDs:  1=Admin  2=Org Admin  3=User  4=Publisher  5=Sync user  6=Read only
    # ---- Admin user for Org A already exists (admin@tisp.local) ----

    # ---- Org B users ----
    create_user \
        "${ORG_B_ADMIN_EMAIL:-admin-b@telcoguard.example}" \
        "${ORG_B_ADMIN_PASSWORD:-TelcoB@dm1n!}" \
        "$ORG_B_ID" "2"

    create_user \
        "analyst-b@telcoguard.example" \
        "An@lystB!2024" \
        "$ORG_B_ID" "3"

    # ---- Org C users ----
    create_user \
        "${ORG_C_ADMIN_EMAIL:-admin-c@extguest.example}" \
        "${ORG_C_ADMIN_PASSWORD:-GuestC@dm1n!}" \
        "$ORG_C_ID" "6"   # Read-only role

    create_user \
        "analyst-c@extguest.example" \
        "An@lystC!2024" \
        "$ORG_C_ID" "6"   # Read-only role

    # ---- Sharing Groups ----
    SG_PARTNER=$(create_sharing_group \
        "TISP Partners (A+B)" \
        "Restricted sharing for FinCorp SOC and TelcoGuard SOC – TLP:AMBER events")
    add_org_to_sharing_group "$SG_PARTNER" "1" "true"
    add_org_to_sharing_group "$SG_PARTNER" "$ORG_B_ID" "false"

    SG_PUBLIC=$(create_sharing_group \
        "TISP Public (A+B+C)" \
        "Open sharing for all TISP members – TLP:WHITE/GREEN events only")
    add_org_to_sharing_group "$SG_PUBLIC" "1" "true"
    add_org_to_sharing_group "$SG_PUBLIC" "$ORG_B_ID" "false"
    add_org_to_sharing_group "$SG_PUBLIC" "$ORG_C_ID" "false"

    # ---- Platform settings ----
    set_misp_setting "MISP.default_event_distribution" "1"  # This community
    set_misp_setting "MISP.default_attribute_distribution" "5"  # Inherit
    set_misp_setting "MISP.tagging" "true"
    set_misp_setting "MISP.full_tags_on_export_enabled" "true"
    set_misp_setting "MISP.host_org_id" "1"
    set_misp_setting "Plugin.Enrichment_enabled" "true"
    set_misp_setting "Plugin.Enrichment_hover_enabled" "true"
    set_misp_setting "Plugin.Enrichment_timeout" "30"

    # ---- Add OSINT feed (CIRCL OSINT feed, free) ----
    log "Adding CIRCL OSINT feed..."
    misp_api POST /feeds/add "$(cat <<'JSON'
{
    "Feed": {
        "name": "CIRCL OSINT Feed",
        "provider": "CIRCL",
        "url": "https://www.circl.lu/doc/misp/feed-osint",
        "rules": "",
        "enabled": true,
        "distribution": 1,
        "sharing_group_id": 0,
        "tag_id": 0,
        "default": true,
        "source_format": "misp",
        "fixed_event": false,
        "delta_merge": false,
        "event_id": 0,
        "publish": false,
        "override_ids": false,
        "settings": "",
        "input_source": "network",
        "delete_local_file": false,
        "lookup_visible": true,
        "caching_enabled": true,
        "force_to_ids": false,
        "orgc_id": 1,
        "tag_collection_id": 0
    }
}
JSON
)" > /dev/null

    log "======================================================"
    log "Organisation bootstrap complete."
    log "  Org A (FinCorp SOC)   – ID 1  – admin: ${ADMIN_EMAIL}"
    log "  Org B (TelcoGuard SOC) – ID ${ORG_B_ID} – admin: ${ORG_B_ADMIN_EMAIL:-admin-b@telcoguard.example}"
    log "  Org C (External Guest) – ID ${ORG_C_ID} – read-only: ${ORG_C_ADMIN_EMAIL:-admin-c@extguest.example}"
    log "  Sharing Group (Partners A+B): ID ${SG_PARTNER}"
    log "  Sharing Group (Public A+B+C): ID ${SG_PUBLIC}"
    log "======================================================"
}

main "$@"
