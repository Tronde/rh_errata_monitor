#!/usr/bin/env bash
# rh_errata_monitor.sh -- Monitor Red Hat Errata Search API for new errata.
#
# Queries the public Solr-backed endpoint at
# https://access.redhat.com/hydra/rest/search/kcs (no authentication required)
# for errata matching user-defined product and synopsis filters.
#
# Dependencies: curl, jq
#
# Usage:
#   ./rh_errata_monitor.sh [global-flags] <command> [command-flags]
#
# Commands:
#   monitor        Check for new errata per filter (default)
#   list-products  List available product names from the API
#   search         One-off stateless errata search
#
# Run with --help for full usage.

set -euo pipefail

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

readonly API_URL="https://access.redhat.com/hydra/rest/search/kcs"
readonly CVE_API_URL="https://access.redhat.com/hydra/rest/securitydata/cve.json"
readonly CVE_PAGE_SIZE=1000
readonly ERRATA_EXPLANATION_LINK='[Explaining Red Hat Errata (RHSA, RHBA, and RHEA)](https://access.redhat.com/articles/explaining_redhat_errata)'
readonly USER_AGENT="rh-errata-monitor-bash/1.0"
readonly ROWS_PER_PAGE=500
readonly MAX_RETRIES=1
readonly RETRY_DELAY=3
readonly FIELD_LIST="id,portal_severity,portal_advisory_type,portal_product_names,portal_publication_date,portal_update_date,portal_synopsis,view_uri"

# Defaults
FILTERS_FILE="filters.conf"
FILTERS_EXPLICIT=false
STATE_FILE=".errata_state.json"
INITIAL_DAYS=30
OUTPUT_FORMAT="md"
OUTPUT_FILE=""
EXIT_CODE_MODE=false
DRY_RUN=false
VERBOSE=false
CVSS_ENABLED=true
declare -A CVSS_CACHE=()
ENRICHED_DOCS="[]"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

log_debug() { $VERBOSE && echo "DEBUG: $*" >&2 || true; }
log_warn()  { echo "WARNING: $*" >&2; }
log_error() { echo "ERROR: $*" >&2; }

# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------

check_deps() {
    local missing=()
    command -v curl >/dev/null 2>&1 || missing+=(curl)
    command -v jq   >/dev/null 2>&1 || missing+=(jq)
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required dependencies: ${missing[*]}"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

api_get() {
    local url="$1"
    local attempt

    for (( attempt=0; attempt<=MAX_RETRIES; attempt++ )); do
        local http_code body
        body=$(curl -s -w "\n%{http_code}" \
            -H "User-Agent: ${USER_AGENT}" \
            --max-time 30 \
            "$url") || true

        http_code=$(echo "$body" | tail -1)
        body=$(echo "$body" | sed '$d')

        if [[ "$http_code" == "200" ]]; then
            echo "$body"
            return 0
        fi

        if [[ "$http_code" -ge 500 ]] && [[ $attempt -lt $MAX_RETRIES ]]; then
            log_debug "Server error $http_code, retrying in ${RETRY_DELAY}s..."
            sleep "$RETRY_DELAY"
            continue
        fi

        log_warn "API returned HTTP $http_code"
        return 1
    done

    return 1
}

fetch_cvss() {
    local advisory_id="$1" page=1 total=0 scored=0 maximum=null
    local unavailable='{"max_cvss3":null,"cvss3_status":"unavailable"}'
    if [[ -z "$advisory_id" ]]; then
        log_warn "Cannot look up CVSS scores: erratum has no advisory ID"
        echo "$unavailable"
        return
    fi
    while true; do
        local body url count summary valid_count page_max
        url="${CVE_API_URL}?advisory=$(urlencode "$advisory_id")&page=${page}&per_page=${CVE_PAGE_SIZE}&isCompressed=false"
        if ! body=$(api_get "$url") || ! echo "$body" | jq -e 'type == "array" and all(.[]; type == "object")' >/dev/null 2>&1; then
            log_warn "CVSS lookup failed for $advisory_id (page $page); score unavailable"
            echo "$unavailable"
            return
        fi
        count=$(echo "$body" | jq 'length')
        summary=$(echo "$body" | jq '
            [.[] | .cvss3_score |
             (if type == "number" then . elif type == "string" then tonumber? else empty end) |
             select(type == "number") | select(. >= 0 and . <= 10)] |
            {count: length, maximum: max}')
        valid_count=$(echo "$summary" | jq '.count')
        page_max=$(echo "$summary" | jq '.maximum')
        total=$((total + count))
        scored=$((scored + valid_count))
        maximum=$(jq -n --argjson a "$maximum" --argjson b "$page_max" '[$a, $b] | max')
        [[ "$count" -lt "$CVE_PAGE_SIZE" ]] && break
        page=$((page + 1))
    done
    local status=ok
    if [[ "$total" -eq 0 ]]; then
        status=no_cves
    elif [[ "$scored" -eq 0 ]]; then
        status=unavailable
    elif [[ "$scored" -lt "$total" ]]; then
        status=partial
    fi
    jq -n --argjson score "$maximum" --arg status "$status" '{max_cvss3:$score, cvss3_status:$status}'
}

enrich_errata() {
    # Call in the parent shell: command substitution would discard the cache.
    ENRICHED_DOCS="$1"
    $CVSS_ENABLED || return 0
    local advisory_id key metadata
    while IFS= read -r advisory_id; do
        key="id:$advisory_id"
        if [[ -z "${CVSS_CACHE[$key]+present}" ]]; then
            CVSS_CACHE["$key"]=$(fetch_cvss "$advisory_id")
        fi
        metadata="${CVSS_CACHE[$key]}"
        ENRICHED_DOCS=$(echo "$ENRICHED_DOCS" | jq --arg id "$advisory_id" --argjson metadata "$metadata" \
            'map(if (.id // "") == $id then . + {_cvss:$metadata} else . end)')
    done < <(echo "$1" | jq -r 'map(.id // "") | unique | .[]')
}

urlencode() {
    printf '%s' "$1" | python3 -c "import urllib.parse, sys; print(urllib.parse.quote(sys.stdin.read(), safe=''))"
}

solr_escape() {
    # Escape Solr special characters: + - ! ( ) { } [ ] ^ " ~ * ? : \ /
    # and two-character operators && ||
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//+/\\+}"
    val="${val//-/\\-}"
    val="${val//\!/\\!}"
    val="${val//\(/\\(}"
    val="${val//\)/\\)}"
    val="${val//\{/\\\{}"
    val="${val//\}/\\\}}"
    val="${val//\[/\\[}"
    val="${val//\]/\\]}"
    val="${val//^/\\^}"
    val="${val//\"/\\\"}"
    val="${val//\~/\\~}"
    val="${val//\*/\\*}"
    val="${val//\?/\\?}"
    val="${val//:/\\:}"
    val="${val////\\/}"
    val="${val//&&/\\&\\&}"
    val="${val//||/\\|\\|}"
    printf '%s' "$val"
}

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

validate_date() {
    # Validate that $2 (a date string) matches YYYY-MM-DD. $1 is the flag
    # name, used only for the error message.
    local flag="$1"
    local value="$2"
    if [[ ! "$value" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
        log_error "Invalid date format for $flag: '$value' (expected YYYY-MM-DD)"
        exit 1
    fi
}

validate_output_format() {
    # Validate $OUTPUT_FORMAT against the supported set. Unlike Python's
    # argparse `choices`, bash has no built-in enforcement, so without this
    # an invalid/removed value (e.g. the old "text" format) would silently
    # fall through every case statement and produce blank output instead of
    # a clear error.
    case "$OUTPUT_FORMAT" in
        json|csv|md) ;;
        *)
            log_error "Invalid --format: '$OUTPUT_FORMAT' (expected: json, csv, md)"
            exit 1
            ;;
    esac
}

fetch_valid_product_names() {
    # Returns a JSON array of all known product names (no counts), used to
    # validate user-supplied --product / filters.conf product values.
    # Returns "[]" on failure.
    local url="${API_URL}?"
    url+="q=$(urlencode '*:*')"
    url+="&start=0&rows=0"
    url+="&fq=$(urlencode 'documentKind:("Errata")')"
    url+="&facet=true"
    url+="&facet.field=portal_product_names"
    url+="&facet.mincount=1"
    url+="&facet.limit=1000"

    local body
    if ! body=$(api_get "$url"); then
        echo "[]"
        return 1
    fi

    echo "$body" | jq '[(.facet_counts.facet_fields.portal_product_names // []) as $arr | range(0; $arr|length; 2) as $i | $arr[$i]]'
    return 0
}

validate_products() {
    # Validate that every non-empty product name given as an argument is a
    # known product. Fetches the current product list once and checks all
    # given names against it (exact match). Exits with an error listing any
    # unknown names.  Besides catching typos early, this also guards against
    # Solr query injection: since only names taken verbatim from the API's
    # own facets are accepted, arbitrary quote/operator payloads in a
    # `product` value can never reach the query unescaped.
    #
    # If the product list cannot be fetched (e.g. API unreachable),
    # validation is skipped with a warning rather than blocking the run.
    local -a to_check=()
    local p
    for p in "$@"; do
        [[ -n "$p" ]] && to_check+=("$p")
    done
    [[ ${#to_check[@]} -eq 0 ]] && return 0

    local known
    known=$(fetch_valid_product_names)
    local known_count
    known_count=$(echo "$known" | jq 'length')
    if [[ "$known_count" -eq 0 ]]; then
        log_warn "Could not fetch product list to validate names; proceeding without validation"
        return 0
    fi

    local -a unknown=()
    for p in "${to_check[@]}"; do
        if ! echo "$known" | jq -e --arg p "$p" 'index($p) != null' >/dev/null 2>&1; then
            unknown+=("$p")
        fi
    done

    if [[ ${#unknown[@]} -gt 0 ]]; then
        local joined
        joined=$(printf '"%s", ' "${unknown[@]}")
        joined="${joined%, }"
        log_error "Unknown product name(s): ${joined} (run 'list-products' to see valid names)"
        exit 1
    fi
}

build_url() {
    local query="${1:-*:*}"
    local product="${2:-}"
    local after_date="${3:-}"
    local advisory_type="${4:-}"
    local severity="${5:-}"
    local rows="${6:-$ROWS_PER_PAGE}"
    local start="${7:-0}"
    local sort="${8:-portal_publication_date desc}"
    local synopsis_field="${9:-false}"

    # When synopsis_field is true, wrap query in allTitle:() for precise
    # synopsis matching instead of broad full-text search.
    local effective_q="$query"
    if [[ "$synopsis_field" == "true" ]] && [[ "$query" != "*:*" ]]; then
        effective_q="allTitle:(${query})"
    fi

    local url="${API_URL}?"
    url+="q=$(urlencode "$effective_q")"
    url+="&start=${start}"
    url+="&rows=${rows}"
    url+="&fl=$(urlencode "$FIELD_LIST")"
    url+="&sort=$(urlencode "$sort")"

    # Always filter for Errata documents
    url+="&fq=$(urlencode 'documentKind:("Errata")')"

    if [[ -n "$product" ]]; then
        local escaped_product
        escaped_product=$(solr_escape "$product")
        url+="&fq=$(urlencode "portal_product_names:(\"${escaped_product}\")")"
    fi

    if [[ -n "$after_date" ]]; then
        url+="&fq=$(urlencode "portal_publication_date:[${after_date}T00:00:00Z TO *]")"
    fi

    if [[ -n "$advisory_type" ]]; then
        local mapped
        case "$advisory_type" in
            security)    mapped="Security Advisory" ;;
            bugfix)      mapped="Bug Fix Advisory" ;;
            enhancement) mapped="Product Enhancement Advisory" ;;
            *)           mapped="$advisory_type" ;;
        esac
        url+="&fq=$(urlencode "portal_advisory_type:(\"$(solr_escape "$mapped")\")")"
    fi

    if [[ -n "$severity" ]]; then
        local mapped
        case "$severity" in
            critical)  mapped="Critical" ;;
            important) mapped="Important" ;;
            moderate)  mapped="Moderate" ;;
            low)       mapped="Low" ;;
            *)         mapped="$severity" ;;
        esac
        url+="&fq=$(urlencode "portal_severity:(\"$(solr_escape "$mapped")\")")"
    fi

    echo "$url"
}

fetch_errata() {
    local query="${1:-*:*}"
    local product="${2:-}"
    local after_date="${3:-}"
    local advisory_type="${4:-}"
    local severity="${5:-}"
    local max_rows="${6:-0}"
    local synopsis_field="${7:-false}"

    local all_docs="[]"
    local start=0
    local page_size=$ROWS_PER_PAGE
    if [[ "$max_rows" -gt 0 ]] && [[ "$max_rows" -lt "$page_size" ]]; then
        page_size=$max_rows
    fi

    while true; do
        local url
        url=$(build_url "$query" "$product" "$after_date" "$advisory_type" "$severity" "$page_size" "$start" "portal_publication_date desc" "$synopsis_field")

        log_debug "GET $url"

        local body
        if ! body=$(api_get "$url"); then
            echo "$all_docs"
            return 1
        fi

        local docs num_found
        docs=$(echo "$body" | jq -r '.response.docs // []')
        num_found=$(echo "$body" | jq -r '.response.numFound // 0')
        local doc_count
        doc_count=$(echo "$docs" | jq 'length')

        if [[ "$doc_count" -eq 0 ]]; then
            break
        fi

        all_docs=$(echo "$all_docs $docs" | jq -s '.[0] + .[1]')

        local total
        total=$(echo "$all_docs" | jq 'length')

        if [[ "$max_rows" -gt 0 ]] && [[ "$total" -ge "$max_rows" ]]; then
            all_docs=$(echo "$all_docs" | jq ".[:${max_rows}]")
            break
        fi

        if [[ "$doc_count" -lt "$page_size" ]]; then
            break
        fi

        start=$((start + doc_count))
        if [[ "$start" -ge "$num_found" ]]; then
            break
        fi
    done

    echo "$all_docs"
    return 0
}

# ---------------------------------------------------------------------------
# INI parser
# ---------------------------------------------------------------------------

parse_filters() {
    local file="$1"

    if [[ ! -f "$file" ]]; then
        log_error "Filters file not found: $file"
        exit 1
    fi

    FILTER_NAMES=()
    declare -gA FILTER_PRODUCT=()
    declare -gA FILTER_SYNOPSIS=()

    local current_section=""
    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip leading/trailing whitespace
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"

        # Skip empty lines and comments
        [[ -z "$line" || "$line" == \#* || "$line" == \;* ]] && continue

        # Section header
        if [[ "$line" =~ ^\[([^]]+)\]$ ]]; then
            current_section="${BASH_REMATCH[1]}"
            FILTER_NAMES+=("$current_section")
            FILTER_PRODUCT["$current_section"]=""
            FILTER_SYNOPSIS["$current_section"]=""
            continue
        fi

        # Key = value
        if [[ -n "$current_section" ]] && [[ "$line" == *=* ]]; then
            local key="${line%%=*}"
            local value="${line#*=}"
            key="${key#"${key%%[![:space:]]*}"}"
            key="${key%"${key##*[![:space:]]}"}"
            value="${value#"${value%%[![:space:]]*}"}"
            value="${value%"${value##*[![:space:]]}"}"

            case "$key" in
                product)  FILTER_PRODUCT["$current_section"]="$value" ;;
                synopsis) FILTER_SYNOPSIS["$current_section"]="$value" ;;
            esac
        fi
    done < "$file"

    if [[ ${#FILTER_NAMES[@]} -eq 0 ]]; then
        log_error "No filter sections found in $file"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# State management
# ---------------------------------------------------------------------------

load_state() {
    if [[ -f "$STATE_FILE" ]]; then
        local raw
        raw=$(cat "$STATE_FILE")
        if echo "$raw" | jq '.' >/dev/null 2>&1; then
            echo "$raw"
        else
            log_warn "Could not read state file ($STATE_FILE), starting fresh."
            echo '{}'
        fi
    else
        echo '{}'
    fi
}

save_state() {
    local state="$1"
    echo "$state" | jq '.' > "$STATE_FILE"
}

get_after_date() {
    local state="$1"
    local last_run
    last_run=$(echo "$state" | jq -r '.last_run // empty')

    if [[ -n "$last_run" ]]; then
        echo "${last_run:0:10}"
    else
        date -u -d "-${INITIAL_DAYS} days" +%Y-%m-%d 2>/dev/null \
            || date -u -v-${INITIAL_DAYS}d +%Y-%m-%d 2>/dev/null
    fi
}

# ---------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------

format_errata_json() {
    local docs_json="$1"
    local filter_name="${2:-}"

    if [[ -n "$filter_name" ]]; then
        echo "$docs_json" | jq --arg f "$filter_name" '[.[] | {
            filter: $f,
            id: .id,
            synopsis: .portal_synopsis,
            type: .portal_advisory_type,
            severity: (.portal_severity // "None"),
            date: ((.portal_publication_date // "N/A") | .[:10]),
            products: ((.portal_product_names // []) | join(", ")),
            url: (.view_uri // "N/A")
        } + (._cvss // {})]'
    else
        echo "$docs_json" | jq '[.[] | {
            id: .id,
            synopsis: .portal_synopsis,
            type: .portal_advisory_type,
            severity: (.portal_severity // "None"),
            date: ((.portal_publication_date // "N/A") | .[:10]),
            products: ((.portal_product_names // []) | join(", ")),
            url: (.view_uri // "N/A")
        } + (._cvss // {})]'
    fi
}

format_errata_csv_header() {
    local with_filter="${1:-false}"
    if $with_filter; then
        printf '%s' "filter,id,synopsis,type,severity,date,products,url"
    else
        printf '%s' "id,synopsis,type,severity,date,products,url"
    fi
    if $CVSS_ENABLED; then
        printf ',max_cvss3,cvss3_status'
    fi
    printf '\n'
}

format_errata_csv_rows() {
    local docs_json="$1"
    local filter_name="${2:-}"

    if [[ -n "$filter_name" ]]; then
        echo "$docs_json" | jq -r --arg f "$filter_name" '.[] |
            [$f, .id, .portal_synopsis, .portal_advisory_type,
             (.portal_severity // "None"),
             ((.portal_publication_date // "N/A") | .[:10]),
             ((.portal_product_names // []) | join(", ")),
             (.view_uri // "N/A")] + (if has("_cvss") then [._cvss.max_cvss3, ._cvss.cvss3_status] else [] end)
            | @csv'
    else
        echo "$docs_json" | jq -r '.[] |
            [.id, .portal_synopsis, .portal_advisory_type,
             (.portal_severity // "None"),
             ((.portal_publication_date // "N/A") | .[:10]),
             ((.portal_product_names // []) | join(", ")),
             (.view_uri // "N/A")] + (if has("_cvss") then [._cvss.max_cvss3, ._cvss.cvss3_status] else [] end)
            | @csv'
    fi
}

format_errata_md() {
    # Markdown bullet rows (indented 2 spaces): "  - YYYY-MM-DD - [id - synopsis] (url) - severity"
    # filter_name is accepted (unused) for signature symmetry with the
    # other format_errata_* helpers.
    local docs_json="$1"

    echo "$docs_json" | jq -r '
        def cvss_label:
            if .cvss3_status == "no_cves" then "no associated CVEs"
            elif .max_cvss3 == null then "unavailable"
            else (.max_cvss3 | tostring | if contains(".") then . else . + ".0" end) +
                 (if .cvss3_status == "partial" then " (partial)" else "" end)
            end;
        .[] | "  - " + ((.portal_publication_date // "N/A") | .[:10]) + 
        " - [\(.id // "N/A") - \(.portal_synopsis // "N/A")] (\(.view_uri // "N/A")) - \(.portal_severity // "None")" +
        (if has("_cvss") then " - Max CVSS v3: " + (._cvss | cvss_label) else "" end)
    '
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

cmd_monitor() {
    local reset_filters=()
    local reset_after=""

    # Parse monitor-specific args
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --reset-filters)
                shift
                while [[ $# -gt 0 ]] && [[ "$1" != --* ]]; do
                    reset_filters+=("$1")
                    shift
                done
                ;;
            --reset-after)
                shift
                reset_after="${1:-}"
                shift
                ;;
            *)
                log_error "Unknown monitor flag: $1"
                usage
                exit 1
                ;;
        esac
    done

    if [[ -n "$reset_after" ]]; then
        validate_date "--reset-after" "$reset_after"
        if [[ ${#reset_filters[@]} -eq 0 ]]; then
            log_error "--reset-after requires --reset-filters"
            exit 1
        fi
    fi

    # Handle reset
    if [[ ${#reset_filters[@]} -gt 0 ]]; then
        _reset_state "$reset_after" "${reset_filters[@]}"
        return
    fi

    parse_filters "$FILTERS_FILE"

    local state
    state=$(load_state)
    local after_date
    after_date=$(get_after_date "$state")

    if $DRY_RUN; then
        echo "Dry run -- the following queries would be made:"
        for name in "${FILTER_NAMES[@]}"; do
            local q="${FILTER_SYNOPSIS[$name]:-*:*}"
            [[ -z "$q" ]] && q="*:*"
            local product="${FILTER_PRODUCT[$name]:-}"
            echo "  [$name]"
            echo "    query:   $q"
            [[ -n "$product" ]] && echo "    product: $product"
            echo "    after:   $after_date"
        done
        return
    fi

    validate_products "${FILTER_PRODUCT[@]}"

    log_debug "Querying errata published after $after_date for ${#FILTER_NAMES[@]} filter(s)"

    local all_json_results="[]"
    local all_succeeded=true
    local total_new=0
    local filters_with_new=0
    local output=""

    # CSV header
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        output=$(format_errata_csv_header true)
        output+=$'\n'
    fi

    for (( i=0; i<${#FILTER_NAMES[@]}; i++ )); do
        local name="${FILTER_NAMES[$i]}"
        local q="${FILTER_SYNOPSIS[$name]:-}"
        [[ -z "$q" ]] && q="*:*"
        local product="${FILTER_PRODUCT[$name]:-}"

        log_debug "Querying filter: $name (q=$q, product=$product)"

        local docs
        if ! docs=$(fetch_errata "$q" "$product" "$after_date" "" "" "0" "true"); then
            all_succeeded=false
            docs="[]"
        fi

        # Get previously seen errata IDs for this filter
        local seen_ids
        seen_ids=$(echo "$state" | jq -r --arg n "$name" '.seen_errata[$n] // [] | .[]')

        # Filter out already-seen errata
        local new_docs
        if [[ -n "$seen_ids" ]]; then
            local seen_json
            seen_json=$(echo "$seen_ids" | jq -R -s 'split("\n") | map(select(. != ""))')
            new_docs=$(echo "$docs" | jq --argjson seen "$seen_json" '[.[] | select(.id as $id | $seen | index($id) | not)]')
        else
            new_docs="$docs"
        fi

        local new_count
        new_count=$(echo "$new_docs" | jq 'length')
        total_new=$((total_new + new_count))
        [[ "$new_count" -gt 0 ]] && filters_with_new=$((filters_with_new + 1))

        enrich_errata "$new_docs"
        new_docs="$ENRICHED_DOCS"

        # Format per filter
        case "$OUTPUT_FORMAT" in
            json)
                local json_chunk
                json_chunk=$(format_errata_json "$new_docs" "$name")
                all_json_results=$(echo "$all_json_results $json_chunk" | jq -s '.[0] + .[1]')
                ;;
            csv)
                if [[ "$new_count" -gt 0 ]]; then
                    output+=$(format_errata_csv_rows "$new_docs" "$name")
                    output+=$'\n'
                fi
                ;;
            md)
                output+="### ${name} (${new_count} new errat"
                if [[ "$new_count" -eq 1 ]]; then
                    output+="um"
                else
                    output+="a"
                fi
                output+=" since ${after_date})"$'\n'
                output+=$'\n'
                if [[ "$new_count" -eq 0 ]]; then
                    output+="  - none"$'\n'
                else
                    output+=$(format_errata_md "$new_docs" "$name")
                    output+=$'\n'
                fi
                output+=$'\n'
                ;;
        esac

        # Update seen errata in state
        local all_ids
        all_ids=$(echo "$docs" | jq '[.[].id] | sort')
        local existing_ids
        existing_ids=$(echo "$state" | jq --arg n "$name" '.seen_errata[$n] // []')
        local merged_ids
        merged_ids=$(echo "$existing_ids $all_ids" | jq -s '.[0] + .[1] | unique | sort')
        state=$(echo "$state" | jq --arg n "$name" --argjson ids "$merged_ids" '.seen_errata[$n] = $ids')

        if [[ $i -lt $((${#FILTER_NAMES[@]} - 1)) ]]; then
            sleep 0.5
        fi
    done

    # Final output
    case "$OUTPUT_FORMAT" in
        json)
            echo "$all_json_results" | jq '.'
            ;;
        csv)
            echo -n "$output"
            ;;
        md)
            output+="**Total: ${total_new} new errat"
            if [[ "$total_new" -eq 1 ]]; then
                output+="um"
            else
                output+="a"
            fi
            output+=" since ${after_date} across ${filters_with_new} filter"
            [[ "$filters_with_new" -ne 1 ]] && output+="s"
            output+="**"
            output+=$'\n\n'"$ERRATA_EXPLANATION_LINK"
            echo "$output"
            ;;
    esac

    # Write to file
    if [[ -n "$OUTPUT_FILE" ]]; then
        case "$OUTPUT_FORMAT" in
            json) echo "$all_json_results" | jq '.' > "$OUTPUT_FILE" ;;
            csv)  echo -n "$output" > "$OUTPUT_FILE" ;;
            md)   echo "$output" > "$OUTPUT_FILE" ;;
        esac
        echo "Report written to $OUTPUT_FILE"
    fi

    # Update last_run
    if $all_succeeded; then
        state=$(echo "$state" | jq --arg ts "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" '.last_run = $ts')
    else
        log_warn "Some filters failed; last_run timestamp NOT updated. Re-run to retry."
    fi

    save_state "$state"

    if $EXIT_CODE_MODE && [[ "$total_new" -gt 0 ]]; then
        exit 2
    fi
}

cmd_list_products() {
    local search=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --search|-s)
                shift
                search="${1:-}"
                shift
                ;;
            *)
                log_error "Unknown list-products flag: $1"
                usage
                exit 1
                ;;
        esac
    done

    if $DRY_RUN; then
        echo "Dry run -- would query product facets from the API"
        return
    fi

    local url="${API_URL}?"
    url+="q=$(urlencode '*:*')"
    url+="&start=0&rows=0"
    url+="&fq=$(urlencode 'documentKind:("Errata")')"
    url+="&facet=true"
    url+="&facet.field=portal_product_names"
    url+="&facet.mincount=1"
    url+="&facet.limit=1000"

    log_debug "GET $url"

    local body
    if ! body=$(api_get "$url"); then
        log_error "Failed to fetch product list"
        exit 1
    fi

    local products
    products=$(echo "$body" | jq '.facet_counts.facet_fields.portal_product_names // []')

    # Convert pairs to objects
    local products_list
    products_list=$(echo "$products" | jq '[range(0; length; 2) as $i | {name: .[$i], count: .[$i+1]}]')

    # Apply search filter
    if [[ -n "$search" ]]; then
        local search_lower
        search_lower=$(echo "$search" | tr '[:upper:]' '[:lower:]')
        products_list=$(echo "$products_list" | jq --arg s "$search_lower" '[.[] | select(.name | ascii_downcase | contains($s))]')
    fi

    local count
    count=$(echo "$products_list" | jq 'length')

    if [[ "$count" -eq 0 ]]; then
        echo "No products found."
        return
    fi

    case "$OUTPUT_FORMAT" in
        json)
            echo "$products_list" | jq '[.[] | {product: .name, errata_count: .count}]'
            ;;
        csv)
            echo "product,errata_count"
            echo "$products_list" | jq -r '.[] | [.name, .count] | @csv'
            ;;
        md)
            echo "$products_list" | jq -r '.[] | "  - \(.name) (\(.count) errata)"'
            echo ""
            if [[ -n "$search" ]]; then
                echo "**Total: ${count} products (filtered by: \"$search\")**"
            else
                echo "**Total: ${count} products**"
            fi
            ;;
    esac

    if [[ -n "$OUTPUT_FILE" ]]; then
        case "$OUTPUT_FORMAT" in
            json) echo "$products_list" | jq '[.[] | {product: .name, errata_count: .count}]' > "$OUTPUT_FILE" ;;
            csv)
                {
                    echo "product,errata_count"
                    echo "$products_list" | jq -r '.[] | [.name, .count] | @csv'
                } > "$OUTPUT_FILE"
                ;;
            md)
                {
                    echo "$products_list" | jq -r '.[] | "  - \(.name) (\(.count) errata)"'
                    echo ""
                    echo "**Total: ${count} products**"
                } > "$OUTPUT_FILE"
                ;;
        esac
        echo "Written to $OUTPUT_FILE"
    fi
}

cmd_search() {
    local product="" synopsis="" after="" advisory_type="" severity=""
    local rows=50

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --filters)    shift; FILTERS_FILE="${1:-filters.conf}"; FILTERS_EXPLICIT=true; shift ;;
            --product)    shift; product="${1:-}"; shift ;;
            --synopsis)   shift; synopsis="${1:-}"; shift ;;
            --after)      shift; after="${1:-}"; shift ;;
            --type)       shift; advisory_type="${1:-}"; shift ;;
            --severity)   shift; severity="${1:-}"; shift ;;
            --rows)       shift; rows="${1:-50}"; shift ;;
            *)
                log_error "Unknown search flag: $1"
                usage
                exit 1
                ;;
        esac
    done

    if [[ -n "$after" ]]; then
        validate_date "--after" "$after"
    fi

    if $FILTERS_EXPLICIT; then
        if [[ ! -f "$FILTERS_FILE" ]]; then
            log_error "Filters file not found: $FILTERS_FILE"
            exit 1
        fi
        _cmd_search_filters "$after" "$advisory_type" "$severity" "$rows"
    else
        _cmd_search_flat "$product" "$synopsis" "$after" "$advisory_type" "$severity" "$rows"
    fi
}

_cmd_search_flat() {
    local product="$1" synopsis="$2" after="$3"
    local advisory_type="$4" severity="$5" rows="$6"
    local q="${synopsis:-*:*}"

    if $DRY_RUN; then
        echo "Dry run -- the following query would be made:"
        echo "  query:    $q"
        [[ -n "$product" ]]       && echo "  product:  $product"
        [[ -n "$after" ]]         && echo "  after:    $after"
        [[ -n "$advisory_type" ]] && echo "  type:     $advisory_type"
        [[ -n "$severity" ]]      && echo "  severity: $severity"
        echo "  rows:     $rows"
        return
    fi

    validate_products "$product"

    local docs
    if ! docs=$(fetch_errata "$q" "$product" "$after" "$advisory_type" "$severity" "$rows"); then
        local doc_count
        doc_count=$(echo "$docs" | jq 'length')
        if [[ "$doc_count" -eq 0 ]]; then
            echo "Error: API request failed."
            exit 1
        fi
    fi

    enrich_errata "$docs"
    docs="$ENRICHED_DOCS"
    local doc_count
    doc_count=$(echo "$docs" | jq 'length')

    case "$OUTPUT_FORMAT" in
        json)
            format_errata_json "$docs"
            ;;
        csv)
            format_errata_csv_header false
            if [[ "$doc_count" -gt 0 ]]; then
                format_errata_csv_rows "$docs"
            fi
            ;;
        md)
            if [[ "$doc_count" -gt 0 ]]; then
                format_errata_md "$docs"
            else
                echo "  - none"
            fi
            echo ""
            echo -n "**Total: ${doc_count} errat$([ "$doc_count" -eq 1 ] && echo "um" || echo "a")"
            [[ -n "$after" ]] && echo -n " since ${after}"
            echo "**"
            printf '\n%s\n' "$ERRATA_EXPLANATION_LINK"
            ;;
    esac

    if [[ -n "$OUTPUT_FILE" ]]; then
        case "$OUTPUT_FORMAT" in
            json) format_errata_json "$docs" > "$OUTPUT_FILE" ;;
            csv)
                {
                    format_errata_csv_header false
                    [[ "$doc_count" -gt 0 ]] && format_errata_csv_rows "$docs"
                } > "$OUTPUT_FILE"
                ;;
            md)
                {
                    if [[ "$doc_count" -gt 0 ]]; then
                        format_errata_md "$docs"
                    else
                        echo "  - none"
                    fi
                    echo ""
                    if [[ -n "$after" ]]; then
                        echo "**Total: ${doc_count} errat$([ "$doc_count" -eq 1 ] && echo "um" || echo "a") since ${after}**"
                    else
                        echo "**Total: ${doc_count} errat$([ "$doc_count" -eq 1 ] && echo "um" || echo "a")**"
                    fi
                    printf '\n%s\n' "$ERRATA_EXPLANATION_LINK"
                } > "$OUTPUT_FILE"
                ;;
        esac
        echo "Report written to $OUTPUT_FILE"
    fi
}

_cmd_search_filters() {
    local after="$1" advisory_type="$2" severity="$3" rows="$4"

    parse_filters "$FILTERS_FILE"

    if $DRY_RUN; then
        echo "Dry run -- the following queries would be made:"
        for name in "${FILTER_NAMES[@]}"; do
            local q="${FILTER_SYNOPSIS[$name]:-*:*}"
            [[ -z "$q" ]] && q="*:*"
            local product="${FILTER_PRODUCT[$name]:-}"
            echo "  [$name]"
            echo "    query:   $q"
            [[ -n "$product" ]]       && echo "    product: $product"
            [[ -n "$after" ]]         && echo "    after:   $after"
            [[ -n "$advisory_type" ]] && echo "    type:    $advisory_type"
            [[ -n "$severity" ]]      && echo "    severity: $severity"
            echo "    rows:    $rows"
        done
        return
    fi

    validate_products "${FILTER_PRODUCT[@]}"

    local all_json_results="[]"
    local total=0
    local filters_with_results=0
    local output=""

    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        output=$(format_errata_csv_header true)
        output+=$'\n'
    fi

    for (( i=0; i<${#FILTER_NAMES[@]}; i++ )); do
        local name="${FILTER_NAMES[$i]}"
        local q="${FILTER_SYNOPSIS[$name]:-}"
        [[ -z "$q" ]] && q="*:*"
        local product="${FILTER_PRODUCT[$name]:-}"

        log_debug "Querying filter: $name (q=$q, product=$product)"

        local docs
        if ! docs=$(fetch_errata "$q" "$product" "$after" "$advisory_type" "$severity" "$rows" "true"); then
            docs="[]"
        fi

        enrich_errata "$docs"
        docs="$ENRICHED_DOCS"
        local doc_count
        doc_count=$(echo "$docs" | jq 'length')
        total=$((total + doc_count))
        [[ "$doc_count" -gt 0 ]] && filters_with_results=$((filters_with_results + 1))

        case "$OUTPUT_FORMAT" in
            json)
                local json_chunk
                json_chunk=$(format_errata_json "$docs" "$name")
                all_json_results=$(echo "$all_json_results $json_chunk" | jq -s '.[0] + .[1]')
                ;;
            csv)
                if [[ "$doc_count" -gt 0 ]]; then
                    output+=$(format_errata_csv_rows "$docs" "$name")
                    output+=$'\n'
                fi
                ;;
            md)
                output+="### ${name} (${doc_count} errat"
                if [[ "$doc_count" -eq 1 ]]; then
                    output+="um"
                else
                    output+="a"
                fi
                [[ -n "$after" ]] && output+=" since ${after}"
                output+=")"$'\n'
                output+=$'\n'
                if [[ "$doc_count" -eq 0 ]]; then
                    output+="  - none"$'\n'
                else
                    output+=$(format_errata_md "$docs" "$name")
                    output+=$'\n'
                fi
                output+=$'\n'
                ;;
        esac

        if [[ $i -lt $((${#FILTER_NAMES[@]} - 1)) ]]; then
            sleep 0.5
        fi
    done

    case "$OUTPUT_FORMAT" in
        json)
            echo "$all_json_results" | jq '.'
            ;;
        csv)
            echo -n "$output"
            ;;
        md)
            output+="**Total: ${total} errat"
            if [[ "$total" -eq 1 ]]; then
                output+="um"
            else
                output+="a"
            fi
            [[ -n "$after" ]] && output+=" since ${after}"
            output+=" across ${filters_with_results} filter"
            [[ "$filters_with_results" -ne 1 ]] && output+="s"
            output+="**"
            output+=$'\n\n'"$ERRATA_EXPLANATION_LINK"
            echo "$output"
            ;;
    esac

    if [[ -n "$OUTPUT_FILE" ]]; then
        case "$OUTPUT_FORMAT" in
            json) echo "$all_json_results" | jq '.' > "$OUTPUT_FILE" ;;
            csv)  echo -n "$output" > "$OUTPUT_FILE" ;;
            md)   echo "$output" > "$OUTPUT_FILE" ;;
        esac
        echo "Report written to $OUTPUT_FILE"
    fi
}

_reset_state() {
    # Args: <reset_after (may be empty string)> <filter_name>...
    # reset_after is passed explicitly (rather than sniffed by regex from a
    # flat argument list) so a filter named like a date can never be
    # misinterpreted as the --reset-after value.
    local reset_after="$1"
    shift
    local filter_names=("$@")

    local state
    state=$(load_state)

    if [[ ${#filter_names[@]} -eq 0 ]]; then
        return
    fi

    local contains_all=false
    for name in "${filter_names[@]}"; do
        [[ "$name" == "all" ]] && contains_all=true
    done

    if $contains_all; then
        local cleared
        cleared=$(echo "$state" | jq -r '.seen_errata // {} | keys | join(", ")')
        [[ -z "$cleared" ]] && cleared="(none)"
        state=$(echo "$state" | jq '.seen_errata = {}')
        echo "Cleared seen errata for all filters: $cleared"
    else
        for name in "${filter_names[@]}"; do
            if echo "$state" | jq -e --arg n "$name" '.seen_errata[$n] != null' >/dev/null 2>&1; then
                state=$(echo "$state" | jq --arg n "$name" 'del(.seen_errata[$n])')
                echo "Cleared seen errata for: $name"
            else
                echo "No state found for: $name (nothing to clear)"
            fi
        done
    fi

    if [[ -n "$reset_after" ]]; then
        state=$(echo "$state" | jq --arg ts "${reset_after}T00:00:00+00:00" '.last_run = $ts')
        echo "Reset last_run to: $reset_after"
    fi

    save_state "$state"
}

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------

usage() {
    cat <<'EOF'
Usage: rh_errata_monitor.sh [global-flags] <command> [command-flags]

Commands:
  monitor        Check for new errata per filter (default)
  list-products  List available product names from the API
  search         One-off stateless errata search
                 (with --filters: runs each filter section, grouped output)

Global flags:
  --filters FILE       Path to INI filter config (default: filters.conf)
  --state-file FILE    Path to JSON state file (default: .errata_state.json)
  --initial-days N     Lookback days on first run (default: 30)
  --format FORMAT      Output: json, csv, md (default: md)
  --output FILE        Write report to file
  --no-cvss            Skip CVE score lookups and omit CVSS report fields
  --exit-code          Exit 2 when new errata found
  --dry-run            Show queries without hitting API
  -v, --verbose        Debug logging
  -h, --help           Show this help

Monitor flags:
  --reset-filters F..  Clear seen-errata for filters (use 'all' for all)
  --reset-after DATE   Rewind last_run to DATE (YYYY-MM-DD)

List-products flags:
  --search, -s TEXT    Filter products by name (case-insensitive)

Search flags:
  --filters FILE       Path to INI filter config (grouped output per filter)
  --product NAME       Filter by product name
  --synopsis TEXT      Search synopsis/content
  --after DATE         Errata after YYYY-MM-DD
  --type TYPE          security, bugfix, enhancement
  --severity SEV       critical, important, moderate, low
  --rows N             Max results (default: 50)
EOF
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
    check_deps

    local command=""
    local cmd_args=()

    # Parse global flags first, then command and its args
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --filters)       shift; FILTERS_FILE="${1:-filters.conf}"; FILTERS_EXPLICIT=true; shift ;;
            --state-file)    shift; STATE_FILE="${1:-.errata_state.json}"; shift ;;
            --initial-days)  shift; INITIAL_DAYS="${1:-30}"; shift ;;
            --format)        shift; OUTPUT_FORMAT="${1:-md}"; shift ;;
            --output)        shift; OUTPUT_FILE="${1:-}"; shift ;;
            --no-cvss)       CVSS_ENABLED=false; shift ;;
            --exit-code)     EXIT_CODE_MODE=true; shift ;;
            --dry-run)       DRY_RUN=true; shift ;;
            -v|--verbose)    VERBOSE=true; shift ;;
            -h|--help)       usage; exit 0 ;;
            monitor|list-products|search)
                command="$1"
                shift
                cmd_args=("$@")
                break
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done

    validate_output_format

    command="${command:-monitor}"

    case "$command" in
        monitor)        cmd_monitor "${cmd_args[@]+"${cmd_args[@]}"}" ;;
        list-products)  cmd_list_products "${cmd_args[@]+"${cmd_args[@]}"}" ;;
        search)         cmd_search "${cmd_args[@]+"${cmd_args[@]}"}" ;;
        *)
            log_error "Unknown command: $command"
            usage
            exit 1
            ;;
    esac
}

main "$@"
