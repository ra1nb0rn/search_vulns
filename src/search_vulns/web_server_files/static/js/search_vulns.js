
var curVulnData = {}, curShownVulnCount = -1, curVulnsSorted = [], curEOLData = {}, onlyShowTheseVulns = null;
var exploit_url_show_max_length = 52, exploit_url_show_max_length_md = 42;
var ignoreGeneralProductVulns = false, onlyShowEDBExploits = false, onlyShowKEV = false;
var showSingleVersionVulns = false, isGoodProductID = true, showPatchedVulns = true;
var noVulnsFoundHtml = '<div class="w-full text-center"><h5 class="text-success">No known vulnerabilities could be found.</h5></div>';
var filterDataSourcesDropdownButtonHtml = `<div class="items-center flex-row mb-2 w-full"><button class="btn btn-sm btn-neutral sm:mr-1 md:mr-2 w-14" id="showDataSourcesAll" onclick="changeDataSourcesConfig(this)">All</button><button class="btn btn-sm btn-neutral w-auto" id="showDataSourcesNone" onclick="changeDataSourcesConfig(this)">None</button></div>`;
var filterVulnDropdownButtonHtml = `<div class="items-center flex-row mb-2 w-full"><button class="btn btn-sm btn-neutral sm:mr-1 md:mr-2 w-14" id="filterVulnsAll" onclick="changeFilterVulns(this)">All</button><button class="btn btn-sm btn-neutral w-auto" id="filterVulnsNone" onclick="changeFilterVulns(this)">None</button></div>`;
var iconUnsorted = '<i class="fa-solid fa-sort"></i>';
var iconSortDesc = '<i class="fa-solid fa-sort-down"></i>';
var iconSortAsc = '<i class="fa-solid fa-sort-up"></i>';
var exportIcon = `<i class="fa-regular fa-copy"></i>`, exportIconSuccess = `<i class="fa-solid fa-check text-success"></i>`;
var curSortColIdx = 1, curSortColAsc = false, searchIgnoreNextKeyup = false;
var doneTypingQueryTimer, queryInput = $('#query'), doneTypingQueryInterval = 600;  //time in ms
var arrowKeyUpDownInterval = null, arrowKeyUpDownIntervalTime = 100, arrowKeyUpDownHoldDetectionTimer = null, arrowKeyUpDownHoldDetectionTime = 150;
var curSelectedProductIDSuggestion = -1, suggestedQueriesJustOpened = false;
var minMatchScore = 0, curVulnTableRowIndex = 0;
const IS_VULN_ID_QUERY_RE = /\b[A-Z]{2,10}(?:-[A-Z0-9]{2,12}){1,4}\b/;
const VULN_TABLE_ROW_BATCH_SIZE = 100;


function htmlEntities(text) {
    if (text == undefined || text == null || text.length < 1)
        return "";
    if (typeof myVar !== "string")
        text = String(text);

    return text.replace(/[\u00A0-\u9999<>\&"']/g, function (c) {
        return '&#' + c.charCodeAt(0) + ';';
    });
}


function escapeMarkdownSimple(text) {
    return text.replace(/[\\|*_\[\]`]/g, function (c) {
        return '\\' + c;
    });
}

function escapeCSV(text) {
    if (typeof text !== 'string')
        text = `${text}`;
    text = text.replaceAll('"', '""');
    if (['=', '+', '-', '@'].some(c => text.startsWith(c)))
        text = "'" + text;
    if (text.includes(',') || text.includes('"'))
        text = `"${text}"`;
    text = text.replaceAll('\n', '\\n');
    return text;
}

function reduceToEDBUrls(allUrls) {
    var edb_urls = [];
    for (var i = 0; i < allUrls.length; i++) {
        if (allUrls[i].startsWith('https://www.exploit-db.com/exploits/'))
            edb_urls.push(allUrls[i]);
    }
    return edb_urls;
}

function getCurrentVulnsSorted() {
    var vulns = Object.values(curVulnData);
    if (curSortColIdx == 0) {  // Vuln ID
        if (curSortColAsc) {
            return vulns.sort(function (vuln1, vuln2) {
                return vuln1.id.localeCompare(vuln2.id);
            });
        }
        else {
            return vulns.sort(function (vuln1, vuln2) {
                return vuln1.id.localeCompare(vuln2.id);
            }).reverse();

        }
    }
    else if (curSortColIdx == 1) {  // CVSS
        if (curSortColAsc) {
            return vulns.sort(function (vuln1, vuln2) {
                if (!vuln1.severity.hasOwnProperty("CVSS"))
                    return -1;
                if (!vuln2.severity.hasOwnProperty("CVSS"))
                    return 1;
                return parseFloat(vuln1.severity.CVSS.score) - parseFloat(vuln2.severity.CVSS.score);
            });
        }
        else {
            return vulns.sort(function (vuln1, vuln2) {
                if (!vuln1.severity.hasOwnProperty("CVSS"))
                    return 1;
                if (!vuln2.severity.hasOwnProperty("CVSS"))
                    return -1;
                return parseFloat(vuln2.severity.CVSS.score) - parseFloat(vuln1.severity.CVSS.score);
            });
        }
    }
    else if (curSortColIdx == 2) {  // EPSS
        if (curSortColAsc) {
            return vulns.sort(function (vuln1, vuln2) {
                if (!vuln1.severity.hasOwnProperty("EPSS"))
                    return -1;
                if (!vuln2.severity.hasOwnProperty("EPSS"))
                    return 1;
                return parseFloat(vuln1.severity.EPSS.score) - parseFloat(vuln2.severity.EPSS.score);
            });
        }
        else {
            return vulns.sort(function (vuln1, vuln2) {
                if (!vuln1.severity.hasOwnProperty("EPSS"))
                    return 1;
                if (!vuln2.severity.hasOwnProperty("EPSS"))
                    return -1;
                return parseFloat(vuln2.severity.EPSS.score) - parseFloat(vuln1.severity.EPSS.score);
            });
        }
    }
    else if (curSortColIdx == 4) {  // Exploits
        if (curSortColAsc) {
            return vulns.sort(function (vuln1, vuln2) {
                var exploits1 = vuln1.exploits || [];
                var exploits2 = vuln2.exploits || [];

                if (onlyShowEDBExploits) {
                    exploits1 = reduceToEDBUrls(exploits1);
                    exploits2 = reduceToEDBUrls(exploits2);
                }

                return parseInt(exploits1.length) - parseInt(exploits2.length);
            });
        }
        else {
            return vulns.sort(function (vuln1, vuln2) {
                var exploits1 = vuln1.exploits || [];
                var exploits2 = vuln2.exploits || [];

                if (onlyShowEDBExploits) {
                    exploits1 = reduceToEDBUrls(exploits1);
                    exploits2 = reduceToEDBUrls(exploits2);
                }

                return parseInt(exploits2.length) - parseInt(exploits1.length);
            });
        }
    }
}

function getVulnTrackCount(vuln) {
    var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    var trackCount = Object.keys(vuln.tracked_by).filter(data_source => !excludedDataSources.includes(data_source)).length;
    return trackCount;
}

function computeVulnConfidence(vuln) {
    var trackCount = getVulnTrackCount(vuln);
    var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    var vulnConfidence;
    if (vuln.match_reason == 'vuln_id')
        vulnConfidence = trackCount
    else {
        vulnConfidence = 0;
        for (const [data_source, vuln_match] of Object.entries(vuln.matched_by)) {
            if (excludedDataSources.includes(data_source))
                continue;
            vulnConfidence += vuln_match.confidence;
        }
    }
    return vulnConfidence
}

function computeVulnMatchScore(vuln) {
    return computeVulnConfidence(vuln) / getVulnTrackCount(vuln);
}

function createVulnTableRowHtml(idx, vuln) {
    var vuln_row_html = '', vuln_style_class = '', vuln_flag_html = '', vuln_id_html = '', cwe_html = '';
    var exploits, cvss, cvss_vector, cvss_version, cvss_badge_css, epss, epss_badge_css, exploit_url_show;
    var vuln_id_ref_map = vuln.aliases;
    var selectedColumns = JSON.parse(localStorage.getItem('vulnTableColumns'))
    var trackCount, vulnConfidence, source_badge_color = "", source_badge_icon = "", source_ref_icon = "";
    var badge_text_style = "", backgroundColorClass = "";
    var excludedVulnIDTypes = JSON.parse(localStorage.getItem('excludedVulnIDTypes'));
    var hasNoVulnIDShown = true;

    if (selectedColumns.length < 1)
        return '';

    // set up references
    for (const vuln_id in vuln_id_ref_map) {
        if (!excludedVulnIDTypes.some(vulnIDType => vuln_id.startsWith(vulnIDType))) {
            vuln_id_html += `<div class="w-full mb-0.3 max-md:whitespace-normal max-md:break-words"><a href="${htmlEntities(vuln_id_ref_map[vuln_id])}" target="_blank" style="color: inherit;">${htmlEntities(vuln_id)}&nbsp;&nbsp;<i class="fa-solid fa-up-right-from-square" style="font-size: 0.92rem"></i></a></div>`;
            hasNoVulnIDShown = false;
        }
    }

    // set up row highlighting
    if (vuln.match_reason == "general_product_uncertain" || vuln.match_reason == "single_higher_version" || vuln.match_reason == "n_a") {
        vuln_style_class += "uncertain-vuln text-base-content/75";
        backgroundColorClass = "bg-warning/15";
    }
    if (vuln.kev.length > 0) {
        vuln_style_class += " exploited-vuln text-base-content";
        backgroundColorClass = "exploited-vuln-bg";
    }
    if (vuln.reported_patched_by.length > 0) {
        vuln_style_class += "  patched-vuln text-base-content/75";  // overwrites color of previous
        backgroundColorClass = "bg-info/25";
    };

    vuln_row_html += `<tr class="${vuln_style_class} ${backgroundColorClass} border-none">`;
    if (selectedColumns.includes('cve')) {
        if (hasNoVulnIDShown)
            return "";

        vuln_row_html += `<td class="text-nowrap whitespace-nowrap relative pr-1 source-badge-cell align-top">` + vuln_id_html;

        // set up icons
        if (vuln.match_reason == "general_product_uncertain") {
            vuln_flag_html += `<span class="vuln-flag-icon" data-tooltip-target="tooltip-general-${idx}" data-tooltip-placement="bottom"><span class="inline-flex shrink-0 items-center justify-center w-5 h-5 rounded-full border bg-warning/15 text-warning"><i class="fa-solid fa-asterisk text-xs"></i></span></span><div id="tooltip-general-${idx}" role="tooltip" class="tooltip relative z-10 w-80 p-2 text-sm invisible rounded-lg shadow-sm opacity-0 bg-base-300" style="white-space:pre-wrap">This vulnerability affects the queried software in general and could be a false positive.<div class="tooltip-arrow" data-popper-arrow></div></div>`;
            source_badge_color = "warning";
        }
        if (vuln.match_reason == "single_higher_version") {
            vuln_flag_html += `<span class="vuln-flag-icon" data-tooltip-target="tooltip-single-${idx}" data-tooltip-placement="bottom"><span class="inline-flex shrink-0 items-center justify-center w-5 h-5 rounded-full border bg-warning/15 text-warning"><i class="fa-solid fa-arrow-up text-xs"></i></span></span><div id="tooltip-single-${idx}" role="tooltip" class="tooltip relative z-10 w-80 p-2 text-sm invisible rounded-lg shadow-sm opacity-0 bg-base-300" style="white-space:pre-wrap">This vulnerability affects only a single higher version of the product and could be a false positive.<div class="tooltip-arrow" data-popper-arrow></div></div>`;
            source_badge_color = "warning";
        }
        if (vuln.kev.length > 0) {
            vuln_flag_html += `<div class="dropdown dropdown-hover dropdown-center exploited-vuln text-base-content self-center"><div class="z-10 inline-flex shrink-0 items-center justify-center w-5 h-5 rounded-full border bg-exploited text-exploited cursor-help" tabindex="0"><i class="fa-solid fa-skull text-xs text-exploited"></i></div><div tabindex="0" class="dropdown-content z-20 w-54 md:w-74 shadow-xl rounded-box m-0 p-0 bg-base-transparent"><div class="mt-2 p-2 rounded-box bg-base-300 border-1 border-exploited break-normal whitespace-normal">This vulnerability has been exploited in the wild according to:<ul tabindex="0" class="list-disc pl-6 mt-1 break-all text-left text-sm font-light">`
            vuln.kev.forEach(kev_ref => {
                vuln_flag_html += `<li class="mt-1"> <a class="link-primary" target="_blank" href="${kev_ref}">${kev_ref}</a></li>`;
            });
            vuln_flag_html += `</ul></div></div></div>`;
        }
        if (vuln.reported_patched_by.length > 0) {
            vuln_flag_html += `<span class="vuln-flag-icon" data-tooltip-target="tooltip-patched-${idx}" data-tooltip-placement="bottom"><span class="inline-flex shrink-0 items-center justify-center w-5 h-5 rounded-full border bg-info/15 text-info"><i class="fa-solid fa-shield text-xs"></i></span><div id="tooltip-patched-${idx}" role="tooltip" class="tooltip relative z-10 w-80 p-2 text-sm invisible rounded-lg shadow-sm opacity-0 bg-base-300" style="white-space:pre-wrap">This vulnerability was reported (back)patched for the queried version and environment.<div class="tooltip-arrow" data-popper-arrow></div></div>`;
            source_badge_color = "info";
            source_badge_icon = "fa-solid fa-shield";
            badge_text_style = "text-base-content/60 group-hover:text-info-content/60";
        }

        if (vuln_flag_html)
            vuln_flag_html = `<div class="w-full flex flex-row items-center gap-1 justify-end ml-3">${vuln_flag_html}</div>`;

        // set up badge with tracking references
        trackCount = getVulnTrackCount(vuln);
        vulnConfidence = computeVulnConfidence(vuln);

        if (vulnConfidence / trackCount < 0.3)
            source_badge_color = "error";  // overwrite warning colors from hints above
        else if (source_badge_color.length < 1) {
            if (vulnConfidence / trackCount >= 0.8)
                source_badge_color = "success";
            else
                source_badge_color = "warning";
        }

        if (source_badge_icon.length < 1)
            source_badge_icon = "fa-solid fa-crosshairs";

        var lastRowHtml = `
        <div class="w-full absolute bottom-1 source-badge-div flex justify-between items-center inset-x-0 px-2">
            <div class="dropdown dropdown-right dropdown-center dropdown-hover">
                <span
                    class="group badge source-badge px-2 py-2.2 mr-0.5 border-1 bg-base-200 border-${source_badge_color} hover:text-${source_badge_color}-content hover:bg-${source_badge_color} hover:border-base-300 hover:border-1 cursor-default text-sm text-${source_badge_color} mr-1 mt-1 mb-1">
                    <i class="${source_badge_icon}"></i><span class="${badge_text_style}">${vulnConfidence}<span class="text-xs">&nbsp;/&nbsp;</span>${trackCount}</span>
                </span>
                <div tabindex="0" class="dropdown-content z-[1] shadow-2xl bg-base-200 rounded-box px-3 py-2 border border-5 border-base-300 space-y-1 w-max max-w-75 sm:max-w-156 md:max-w-256">
        `;

        var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
        Object.keys(vuln.tracked_by).sort().forEach(source => {
            if (excludedDataSources.includes(source))
                return;

            source_ref_icon = ""
            if (vuln.match_reason == "vuln_id")
                source_ref_icon = '<i class="fa-regular fa-circle-check text-success text-lg"></i>';
            else if (source in vuln.matched_by) {
                if (vuln.matched_by[source].match_reason == "general_product_uncertain" ||
                    vuln.matched_by[source].match_reason == "single_higher_version") {
                    source_ref_icon = '<i class="fa-regular fa-circle-check text-warning text-lg"></i>';
                }
                else
                    source_ref_icon = '<i class="fa-regular fa-circle-check text-success text-lg"></i>';
            }
            else if (vuln.reported_patched_by.includes(source))
                source_ref_icon = '<i class="fa-solid fa-shield text-info text-lg"></i>';
            else
                source_ref_icon = '<i class="fa-regular fa-circle-xmark text-error text-lg"></i>';
            lastRowHtml += `
                <div class="flex items-center gap-3 min-w-0">
                    <span class="shrink-0">
                        ${source_ref_icon}
                    </span>
                    <span class="whitespace-normal break-words">
                        <a class="link link-primary" href="${vuln.tracked_by[source]}" target="_blank">${vuln.tracked_by[source]}</a>
                    </span>
                </div>
            `;
        });
        lastRowHtml += `</div></div>`;
        lastRowHtml += vuln_flag_html;
        vuln_row_html += lastRowHtml + "</div>";
        vuln_row_html += "</div></td>";
    }

    if (selectedColumns.includes('cvss')) {
        cvss_vector = "N/A";
        cvss = "N/A";
        cvss_badge_css = "";

        if (vuln.severity.hasOwnProperty("CVSS")) {
            cvss_vector = vuln.severity.CVSS.vector;
            cvss_version = vuln.severity.CVSS.version;
            if (cvss_vector && !cvss_vector.startsWith('CVSS'))
                cvss_vector = "CVSS:2.0/" + cvss_vector;

            cvss = parseFloat(vuln.severity.CVSS.score);
            if (cvss >= 9.0)
                cvss_badge_css = "badge-critical";
            else if (cvss < 9.0 && cvss >= 7.0)
                cvss_badge_css = "badge-high";
            else if (cvss < 7.0 && cvss >= 4.0)
                cvss_badge_css = "badge-medium";
            else if (cvss < 4.0 && cvss >= 0)
                cvss_badge_css = "badge-low";
        }

        if (cvss_vector && cvss_badge_css)
            vuln_row_html += `<td><div class="mx-auto w-fit"><div class="dropdown dropdown-hover ${cvss_badge_css} ${vuln_style_class}"><div class="z-10 badge border-none badge-cvss text-center underline decoration-dotted underline-offset-3 cursor-help py-3 text-nowrap whitespace-nowrap" tabindex="0">${cvss.toFixed(1)}&nbsp;(v${cvss_version})</div><div tabindex="0" class="dropdown-content menu z-20 m-0 p-2 shadow-xl bg-base-300 rounded-box text-nowrap"><div class="cursor-pointer text-smxs w-max max-w-54 sm:max-w-128" onclick="copyToClipboardCVSS(this)"><span><span><i class="fa-regular fa-copy"></i></span>&nbsp;&nbsp;<b class="whitespace-normal break-all">${cvss_vector}</b></span></div></div></div></div></td>`;
        else
            vuln_row_html += `<td><div class="mx-auto w-fit"><div class="dropdown max-sm:dropdown-center dropdown-hover badge-na ${vuln_style_class}"><div class="z-10 badge p-1.5 border-none badge-cvss text-center text-nowrap whitespace-nowrap underline decoration-dotted underline-offset-3 cursor-help" tabindex="0">N / A</div><div tabindex="0" class="dropdown-content z-20 menu m-0 p-2 bg-base-300 rounded-box text-nowrap shadow-xl"><div class="cursor-pointer text-smxs" onclick="copyToClipboardCVSS(this)"><span><span><i class="fa-regular fa-copy"></i></span>&nbsp;&nbsp;<b>Not Available (N/A)</b></span></div></div></div></div></td>`;
    }

    if (selectedColumns.includes('epss')) {
        epss = "";
        epss_badge_css = "";

        if (vuln.severity.hasOwnProperty("EPSS")) {
            epss = parseFloat(vuln.severity.EPSS.score);
            // set custom criticality thresholds
            if (epss >= 0.8)
                epss_badge_css = "badge-critical";
            else if (epss < 0.8 && epss >= 0.5)
                epss_badge_css = "badge-high";
            else if (epss < 0.5 && epss >= 0.2)
                epss_badge_css = "badge-medium";
            else if (epss < 0.2 && epss >= 0)
                epss_badge_css = "badge-low";
        }

        if (epss && epss_badge_css)
            vuln_row_html += `<td class="text-nowrap whitespace-nowrap ${epss_badge_css} ${vuln_style_class} text-center"><div class="z-10 badge p-1.5 border-none badge-cvss text-center" tabindex="0">${htmlEntities(epss)}</div></td>`;
        else
            vuln_row_html += `<td class="text-nowrap whitespace-nowrap ${epss_badge_css} ${vuln_style_class} text-center"><div class="z-10 badge p-1.5 border-none badge-cvss badge-na text-center" tabindex="0">N / A</div></td>`;
    }

    if (selectedColumns.includes('cwe')) {
        vuln_row_html += `<td class="text-wrap dont-break-out mx-auto text-center">`;
        for (const cwe of vuln.cwe_ids) {
            cwe_html += `<a href="https://cwe.mitre.org/data/definitions/${htmlEntities(cwe.split('-')[1])}.html" class="link link-accent" target="_blank">${htmlEntities(cwe)}</a>, `;
        }
        if (cwe_html.length > 0)
            cwe_html = cwe_html.slice(0, -2);  // remove trailing ", "
        if (cwe_html.length < 1)
            cwe_html = "N/A";
        vuln_row_html += cwe_html + "</td>";
    }

    if (selectedColumns.includes('descr')) {
        vuln_row_html += `<td class="text-wrap dont-break-out mx-auto">${htmlEntities(vuln["description"])}</td>`;
    }

    if (selectedColumns.includes('expl')) {
        exploits = [];
        if (vuln.exploits !== undefined) {
            for (var j = 0; j < vuln.exploits.length; j++) {
                if (onlyShowEDBExploits && !vuln.exploits[j].startsWith('https://www.exploit-db.com/exploits/'))
                    continue;

                exploit_url_show = vuln.exploits[j];
                if (exploit_url_show.length > exploit_url_show_max_length) {
                    exploit_url_show = exploit_url_show.substring(0, exploit_url_show_max_length - 2) + '...';
                }
                exploits.push(`<a href="${vuln.exploits[j].replace('"', '&quot;')}" target="_blank" class="link" style="color: inherit;">${htmlEntities(exploit_url_show)}</a>`);
            }
        }
        vuln_row_html += `<td class="max-md:break-all lg:text-nowrap lg:whitespace-nowrap w-max max-w-24 sm:max-w-96 md:max-w-164">${exploits.join("<br>")}</td>`;
    }

    vuln_row_html += "</tr>";
    return vuln_row_html;
}

function resizeSearchVulnsTable() {
    const vulnsTables = document.querySelectorAll(".sv-vuln-table-zebra");
    if (vulnsTables) {
        vulnsTables.forEach(vulnTable => {
            vulnTable.querySelectorAll(".source-badge-cell").forEach(td => {
                let totalContentHeight = 0;
                const children = Array.from(td.children);
                children.forEach(el => {
                    const style = getComputedStyle(el);
                    const marginTop = parseFloat(style.marginTop);
                    const marginBottom = parseFloat(style.marginBottom);
                    const childSum = el.offsetHeight + marginTop + marginBottom;
                    totalContentHeight += childSum;
                });

                const padding =
                    parseFloat(getComputedStyle(td).paddingTop) +
                    parseFloat(getComputedStyle(td).paddingBottom);
                const badgeHeight = td.querySelector(".source-badge-div").offsetHeight;
                td.style.height = (totalContentHeight + padding + badgeHeight * 0.18) + "px";
            });
            vulnTable.classList.remove("invisible");
        });
    }
}

function shouldVulnBeShownGenerally(vuln) {
    if (ignoreGeneralProductVulns && vuln.match_reason == "general_product_uncertain")
        return false;
    if (!showSingleVersionVulns && vuln.match_reason == "single_higher_version")
        return false;
    if (onlyShowKEV && vuln.kev.length == 0)
        return false;
    if (!showPatchedVulns && vuln.reported_patched_by.length > 0)
        return false;
    if (computeVulnMatchScore(vuln) < minMatchScore)
        return false;
    return true;
}

function createNextVulnRowBatchHtml() {
    var curBatchIdx = 0, vulnsHtml = "", curVulnHtml = "";
    const excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    while (curBatchIdx < VULN_TABLE_ROW_BATCH_SIZE) {
        if (curVulnTableRowIndex < curVulnsSorted.length) {
            // skip vuln if configured
            if (!shouldVulnBeShownGenerally(curVulnsSorted[curVulnTableRowIndex])) {
                curVulnTableRowIndex++;
                continue;
            }
            if (Object.keys(curVulnsSorted[curVulnTableRowIndex].matched_by).every(data_source => excludedDataSources.includes(data_source))) {
                curVulnTableRowIndex++;
                continue;
            }
            if (onlyShowTheseVulns == null || onlyShowTheseVulns.includes(curVulnsSorted[curVulnTableRowIndex].id)) {
                curVulnHtml = createVulnTableRowHtml(curVulnTableRowIndex, curVulnsSorted[curVulnTableRowIndex]);
                if (curVulnHtml.length > 0) {
                    vulnsHtml += curVulnHtml;
                    curBatchIdx++;
                }
            }
            curVulnTableRowIndex++;
        }
        else
            break
    }
    return vulnsHtml;
}

function renderSearchResults(sourceFilterID) {
    var sortIconVulnId = iconUnsorted, sortFunctionVulnId = "reorderVulns(0, false)";
    var sortIconCVSS = iconUnsorted, sortFunctionCVSS = "reorderVulns(1, false)";
    var sortIconEPSS = iconUnsorted, sortFunctionEPSS = "reorderVulns(2, false)";
    var sortIconExploits = iconUnsorted, sortFunctionExploits = "reorderVulns(4, false)";

    // retrieve and sort vulns
    curVulnsSorted = getCurrentVulnsSorted();
    if (curSortColIdx == 0) {  // Vuln ID
        if (curSortColAsc) {
            sortIconVulnId = iconSortAsc;
            sortFunctionVulnId = "reorderVulns(0, false)";
        }
        else {
            sortIconVulnId = iconSortDesc;
            sortFunctionVulnId = "reorderVulns(0, true)";
        }
    }
    else if (curSortColIdx == 1) {  // CVSS
        if (curSortColAsc) {
            sortIconCVSS = iconSortAsc;
            sortFunctionCVSS = "reorderVulns(1, false)";
        }
        else {
            sortIconCVSS = iconSortDesc;
            sortFunctionCVSS = "reorderVulns(1, true)";
        }
    }
    else if (curSortColIdx == 2) {  // EPSS
        if (curSortColAsc) {
            sortIconEPSS = iconSortAsc;
            sortFunctionEPSS = "reorderVulns(2, false)";
        }
        else {
            sortIconEPSS = iconSortDesc;
            sortFunctionEPSS = "reorderVulns(2, true)";
        }
    }
    else if (curSortColIdx == 4) {  // Exploits
        if (curSortColAsc) {
            sortIconExploits = iconSortAsc;
            sortFunctionExploits = "reorderVulns(4, false)";
        }
        else {
            sortIconExploits = iconSortDesc;
            sortFunctionExploits = "reorderVulns(4, true)";
        }
    }

    var selectedColumns = JSON.parse(localStorage.getItem('vulnTableColumns'))
    if (selectedColumns.length < 1) {
        $("#vulns").html('');
        return false;
    }

    vulns_html = '<table class="table table-mdsm sv-vuln-table-zebra table-rounded table-auto invisible">';
    vulns_html += '<thead>';
    vulns_html += '<tr>'
    if (selectedColumns.includes('cve')) {
        vulns_html += `<th class="bg-base-300" onclick="${sortFunctionVulnId}" style="white-space: nowrap;">Vuln ID&nbsp;&nbsp;${sortIconVulnId}</th>`;
    }
    if (selectedColumns.includes('cvss')) {
        vulns_html += `<th class="bg-base-300" onclick="${sortFunctionCVSS}" style="white-space: nowrap;">CVSS&nbsp;&nbsp;${sortIconCVSS}</th>`;
    }
    if (selectedColumns.includes('epss')) {
        vulns_html += `<th class="bg-base-300" onclick="${sortFunctionEPSS}" style="white-space: nowrap;">EPSS&nbsp;&nbsp;${sortIconEPSS}</th>`;
    }
    if (selectedColumns.includes('cwe')) {
        vulns_html += '<th class="bg-base-300">CWE ID</th>'
    }
    if (selectedColumns.includes('descr')) {
        vulns_html += '<th class="bg-base-300">Description</th>'
    }
    if (selectedColumns.includes('expl')) {
        vulns_html += `<th class="bg-base-300" onclick="${sortFunctionExploits}" style="white-space: nowrap;">Exploits&nbsp;&nbsp;${sortIconExploits}</th>`;
    }
    vulns_html += "</tr></thead>";
    vulns_html += `<tbody id="vulns-tbody">`;

    var filter_vulns_html = filterVulnDropdownButtonHtml;
    var involved_data_sources = new Set(), allVulnIDTypes = new Set();
    var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    var hiddenVulnsViaDataSources, hiddenVulnViaFilter = false, hiddenVulnViaFilter = false;
    curVulnTableRowIndex = 0;
    curShownVulnCount = 0;
    for (var i = 0; i < curVulnsSorted.length; i++) {
        // append involved data sources
        for (const data_source of Object.keys(curVulnsSorted[i].tracked_by)) {
            involved_data_sources.add(data_source);
        }

        // append involved vuln ID types, assume a dash format
        Object.keys(curVulnsSorted[i].aliases).forEach(vulnID => {
            allVulnIDTypes.add(vulnID.slice(0, vulnID.indexOf("-") + 1))
        });

        // skip vuln if configured
        if (!shouldVulnBeShownGenerally(curVulnsSorted[i]))
            continue;
        if (Object.keys(curVulnsSorted[i].matched_by).every(data_source => excludedDataSources.includes(data_source))) {
            hiddenVulnsViaDataSources = true;
            continue;
        }

        // extract secondary information
        var checked_html = "", margin_html = "";
        if (onlyShowTheseVulns == null || onlyShowTheseVulns.includes(curVulnsSorted[i].id)) {
            checked_html = 'checked="checked"';
        }
        if (!checked_html)
            hiddenVulnViaFilter = true;
        if (i != 0)
            margin_html = "mt-3"

        // add Vuln ID to filter
        filter_vulns_html += `<div class="form-control filter-vulns ${margin_html}"><label class="label cursor-pointer flex items-center gap-4 min-w-0 text-sm"><span class="label-text text-nowrap whitespace-nowrap text-base-content flex-1 min-w-0 text-left">${curVulnsSorted[i]["id"]}</span><input type="checkbox" class="checkbox checkbox-accent rounded-md shrink-0" onclick="changeFilterVulns()" ${checked_html} /></label></div>`;
        curShownVulnCount++;
    }

    // get HTML for vuln row batch and add it to table
    vulns_html += createNextVulnRowBatchHtml();
    vulns_html += "</tbody></table>";

    // update vuln data sources filter
    var filter_data_sources_html = filterDataSourcesDropdownButtonHtml;
    var checked_html = "", margin_html = "";
    for (const data_source of [...involved_data_sources].sort()) {
        if (excludedDataSources.includes(data_source))
            checked_html = "";
        else
            checked_html = "checked=checked";
        filter_data_sources_html += `<div class="form-control ${margin_html}"><label class="label cursor-pointer flex items-center gap-4 min-w-0 text-sm"><span class="label-text text-nowrap whitespace-nowrap text-base-content flex-1 min-w-0 text-left">${htmlEntities(data_source.toUpperCase())}</span><input type="checkbox" class="checkbox checkbox-accent rounded-md shrink-0 filter-data-sources" data-source="${htmlEntities(data_source)}" onclick="changeDataSourcesConfig(this)" ${checked_html} /></label></div>`;
        if (margin_html.length < 1)
            margin_html = "mt-3";
    }

    if (hiddenVulnsViaDataSources)
        document.getElementById("dataSourcesFilterHiddenVulnsNotifier").classList.remove("hidden");
    else
        document.getElementById("dataSourcesFilterHiddenVulnsNotifier").classList.add("hidden");
    if (hiddenVulnViaFilter)
        document.getElementById("vulnFilterHiddenVulnsNotifier").classList.remove("hidden");
    else
        document.getElementById("vulnFilterHiddenVulnsNotifier").classList.add("hidden");

    // update vuln ID type configuration
    if (sourceFilterID != "excludedVulnIDTypes") {
        renderVulnIDTypesSelectionOptions(allVulnIDTypes);
        rerenderOnVulnIDTypesSelection([...allVulnIDTypes], false);
    }

    // update vuln count display
    document.getElementById("vuln-count-display").innerText = curShownVulnCount;

    // display table
    if (curShownVulnCount > 0) {
        // use Template/DocumentFragment for faster operation than jQuery's .html
        const template = document.createElement('template');
        template.innerHTML = vulns_html;

        const container = document.getElementById('vulns');
        container.innerHTML = '';
        container.appendChild(template.content);

        // wait for next animation frame and the resize table with the dynamic source badge
        requestAnimationFrame(() => {
            resizeSearchVulnsTable();
        });
    }

    if (sourceFilterID === undefined || sourceFilterID != "filterDataSourcesDropdown")
        $('#filterDataSourcesDropdown').html(filter_data_sources_html);  // set data source filter HTML
    if (sourceFilterID === undefined || sourceFilterID != "filterVulnsDropdown")
        $('#filterVulnsDropdown').html(filter_vulns_html);  // set Vuln filter HTML

    $('#exportMarkdownIcon').html(exportIcon);
    $('#exportCSVIcon').html(exportIcon);

    initFlowbite();
    fixDropdownClicking();
}

function createVulnsMarkDownTable() {
    var selectedVulns = onlyShowTheseVulns;
    var selectedColumns = JSON.parse(localStorage.getItem('vulnTableColumns'));
    var vulns = getCurrentVulnsSorted(), vuln_id_ref_map;
    var vulns_md = "";
    var has_exploits = false, cur_vuln_has_exploits = false, vulnIDMarkdown = "";
    var cvss_score, cvss_version;
    var exploit_url_show;
    var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    var excludedVulnIDTypes = JSON.parse(localStorage.getItem('excludedVulnIDTypes'));

    for (var i = 0; i < vulns.length; i++) {
        if (selectedVulns != null && selectedVulns.length > 0 && !selectedVulns.includes(vulns[i]["id"]))
            continue;
        if (ignoreGeneralProductVulns && vulns[i].match_reason == "general_product_uncertain")
            continue;
        if (!showSingleVersionVulns && vulns[i].match_reason == "single_higher_version")
            continue;
        if (onlyShowKEV && vulns[i].kev.length == 0)
            continue;
        if (!showPatchedVulns && vulns[i].reported_patched_by.length > 0)
            continue;
        if (computeVulnMatchScore(vulns[i]) < minMatchScore)
            continue;
        if (Object.keys(vulns[i].matched_by).every(data_source => excludedDataSources.includes(data_source)))
            continue;

        if (vulns[i].exploits !== undefined && vulns[i].exploits.length > 0) {
            if (!onlyShowEDBExploits || reduceToEDBUrls(vulns[i].exploits).length > 0) {
                has_exploits = true;
                break
            }
        }
    }

    if (selectedColumns.length > 0) {
        var table_row1 = "|", table_row2 = "|";
        selectedColumns.forEach(column => {
            if (column == 'cve') {
                table_row1 += 'Vuln ID|';
                table_row2 += ':---:|';
            }
            else if (column == 'cvss') {
                table_row1 += 'CVSS|';
                table_row2 += ':---:|';
            }
            else if (column == 'epss') {
                table_row1 += 'EPSS|';
                table_row2 += ':---:|';
            }
            else if (column == 'cwe') {
                table_row1 += 'CWE ID|';
                table_row2 += ':---:|';
            }
            else if (column == 'descr') {
                table_row1 += 'Description|';
                table_row2 += ':---|';
            }
            else if (column == "expl" && has_exploits) {
                table_row1 += 'Exploits|';
                table_row2 += ':---|';
            }
        })
        vulns_md = table_row1 + '\n' + table_row2 + '\n';
    }
    else {
        // default case
        if (has_exploits) {
            vulns_md = '|Vuln ID|CVSS|Description|Exploits|\n';
            vulns_md += '|:---:|:---:|:---|:---|\n';
        }
        else {
            vulns_md = '|Vuln ID|CVSS|Description|\n';
            vulns_md += '|:---:|:---:|:---|\n';
        }
    }

    for (var i = 0; i < vulns.length; i++) {
        if (selectedVulns != null && selectedVulns.length > 0 && !selectedVulns.includes(vulns[i]["id"]))
            continue;
        if (ignoreGeneralProductVulns && vulns[i].match_reason == "general_product_uncertain")
            continue;
        if (!showSingleVersionVulns && vulns[i].match_reason == "single_higher_version")
            continue;
        if (onlyShowKEV && vulns[i].kev.length == 0)
            continue;
        if (!showPatchedVulns && vulns[i].reported_patched_by.length > 0)
            continue;
        if (computeVulnMatchScore(vulns[i]) < minMatchScore)
            continue;
        if (Object.keys(vulns[i].matched_by).every(data_source => excludedDataSources.includes(data_source)))
            continue;

        cur_vuln_has_exploits = false;
        vulns_md += '|';
        if (selectedColumns.length < 1 || selectedColumns.includes("cve")) {
            vulnIDMarkdown = "";
            vuln_id_ref_map = vulns[i].aliases;
            for (const vuln_id in vuln_id_ref_map) {
                if (!excludedVulnIDTypes.some(vulnIDType => vuln_id.startsWith(vulnIDType)))
                    vulnIDMarkdown += `[${vuln_id}](${htmlEntities(vuln_id_ref_map[vuln_id])})<br>`;
            }
            if (vulnIDMarkdown.length < 1) {
                vulns_md = vulns_md.slice(0, -1);  // remove already opened row '|'
                continue;
            }

            vulnIDMarkdown = vulnIDMarkdown.slice(0, -4);  // strip trailing "<br>"
            vulns_md += vulnIDMarkdown;
            vulns_md += "|";
        }
        if (selectedColumns.length < 1 || selectedColumns.includes("cvss")) {
            if (vulns[i].severity.hasOwnProperty("CVSS")) {
                cvss_score = vulns[i].severity.CVSS.score;
                cvss_version = vulns[i].severity.CVSS.version;
                vulns_md += `${cvss_score}&nbsp;(v${cvss_version})|`;
            }
            else
                vulns_md += `N/A|`;
        }
        if (selectedColumns.length > 0 && selectedColumns.includes("epss")) {
            if (vulns[i].severity.hasOwnProperty("EPSS")) {
                vulns_md += `${vulns[i].severity.EPSS.score}|`;
            }
            else
                vulns_md += `N/A|`;
        }
        if (selectedColumns.length > 0 && selectedColumns.includes("cwe")) {
            vulns_md += `${vulns[i].cwe_ids.join(", ")}|`;
        }
        if (selectedColumns.length < 1 || selectedColumns.includes("descr")) {
            var description = htmlEntities(vulns[i]["description"].trim());
            description = description.replaceAll('\n', '<br>');

            // try to keep markdown for nicer display sometimes
            if (description.includes("**") || description.split("`").length - 1 > 1) {
                description = description.replaceAll('|', '\\|');
            }
            // otherwise escape most impactful Markdown characters.
            // not every Markdown character is escaped, because this
            // creates issues with some parsers.
            else {
                description = escapeMarkdownSimple(description);
            }

            vulns_md += `${description}|`;
        }

        if (vulns[i].exploits !== undefined && vulns[i].exploits.length > 0 && (selectedColumns.length < 1 || selectedColumns.includes('expl'))) {
            for (var j = 0; j < vulns[i].exploits.length; j++) {
                if (onlyShowEDBExploits && !vulns[i].exploits[j].startsWith('https://www.exploit-db.com/exploits/'))
                    continue;

                exploit_url_show = vulns[i].exploits[j];
                if (exploit_url_show.length > exploit_url_show_max_length_md) {
                    exploit_url_show = exploit_url_show.substring(0, exploit_url_show_max_length_md - 2) + '...';
                }
                vulns_md += `[${htmlEntities(exploit_url_show)}](${vulns[i].exploits[j]})<br>`;
                cur_vuln_has_exploits = true;
            }
            if (cur_vuln_has_exploits) {
                vulns_md = vulns_md.substring(0, vulns_md.length - 4);  // remove last <br>
                vulns_md += "|";
            }
            else if (has_exploits)
                vulns_md += "|";
        }
        else if (has_exploits && (selectedColumns.length < 1 || selectedColumns.includes('expl')))
            vulns_md += "|";

        vulns_md += '\n'
    }

    return vulns_md;
}

function createVulnsCSV() {
    var selectedVulns = onlyShowTheseVulns;
    var selectedColumns = JSON.parse(localStorage.getItem('vulnTableColumns'))
    var vulns = getCurrentVulnsSorted(), vuln_ids;
    var vulns_csv = "", vuln_ids = "";
    var cvss_score, cvss_version;
    var has_exploits = false;
    var excludedDataSources = JSON.parse(localStorage.getItem('excludedDataSources'));
    var excludedVulnIDTypes = JSON.parse(localStorage.getItem('excludedVulnIDTypes'));

    for (var i = 0; i < vulns.length; i++) {
        if (selectedVulns != null && selectedVulns.length > 0 && !selectedVulns.includes(vulns[i]["id"]))
            continue;
        if (ignoreGeneralProductVulns && vulns[i].match_reason == "general_product_uncertain")
            continue;
        if (!showSingleVersionVulns && vulns[i].match_reason == "single_higher_version")
            continue;
        if (onlyShowKEV && vulns[i].kev.length == 0)
            continue;
        if (!showPatchedVulns && vulns[i].reported_patched_by.length > 0)
            continue;
        if (computeVulnMatchScore(vulns[i]) < minMatchScore)
            continue;
        if (Object.keys(vulns[i].matched_by).every(data_source => excludedDataSources.includes(data_source)))
            continue;

        if (vulns[i].exploits !== undefined && vulns[i].exploits.length > 0) {
            if (!onlyShowEDBExploits || reduceToEDBUrls(vulns[i].exploits).length > 0) {
                has_exploits = true;
                break
            }
        }
    }

    if (selectedColumns.length > 0) {
        selectedColumns.forEach(column => {
            if (column == "cve")
                vulns_csv += 'Vuln ID,';
            else if (column == "cvss")
                vulns_csv += 'CVSS,';
            else if (column == "epss")
                vulns_csv += 'EPSS,';
            else if (column == "cwe")
                vulns_csv += 'CWE ID,';
            else if (column == "descr")
                vulns_csv += 'Description,';
            else if (column == "expl" && has_exploits)
                vulns_csv += 'Exploits,';
        })
        vulns_csv = vulns_csv.slice(0, -1) + '\n';
    }
    else {
        // default
        if (has_exploits)
            vulns_csv = 'Vuln ID,CVSS,Description,Exploits\n';
        else
            vulns_csv = 'Vuln ID,CVSS,Description\n';
    }

    for (var i = 0; i < vulns.length; i++) {
        if (selectedVulns != null && selectedVulns.length > 0 && !selectedVulns.includes(vulns[i]["id"]))
            continue;
        if (ignoreGeneralProductVulns && vulns[i].match_reason == "general_product_uncertain")
            continue;
        if (!showSingleVersionVulns && vulns[i].match_reason == "single_higher_version")
            continue;
        if (onlyShowKEV && vulns[i].kev.length == 0)
            continue;
        if (!showPatchedVulns && vulns[i].reported_patched_by.length > 0)
            continue;
        if (computeVulnMatchScore(vulns[i]) < minMatchScore)
            continue;
        if (Object.keys(vulns[i].matched_by).every(data_source => excludedDataSources.includes(data_source)))
            continue;

        if (selectedColumns.length < 1 || selectedColumns.includes('cve')) {
            vuln_id_ref_map = vulns[i].aliases;
            vuln_ids = [];
            for (const vuln_id in vuln_id_ref_map) {
                if (!excludedVulnIDTypes.some(vulnIDType => vuln_id.startsWith(vulnIDType)))
                    vuln_ids.push(vuln_id);
            }
            if (vuln_ids.length > 0)
                vulns_csv += `${escapeCSV(vuln_ids.join(', '))}`
            else
                continue;
            vulns_csv += ','
        }
        if (selectedColumns.length < 1 || selectedColumns.includes("cvss")) {
            if (vulns[i].severity.hasOwnProperty("CVSS")) {
                cvss_score = vulns[i].severity.CVSS.score;
                cvss_version = vulns[i].severity.CVSS.version;
                vulns_csv += `${escapeCSV(cvss_score + ' (v' + cvss_version + ')')},`;
            }
            else
                vulns_csv += `,`;
        }
        if (selectedColumns.length > 0 && selectedColumns.includes("epss")) {
            if (vulns[i].severity.hasOwnProperty("EPSS")) {
                vulns_csv += `${escapeCSV(vulns[i].severity.EPSS.score)},`;
            }
            else
                vulns_csv += `,`;
        }
        if (selectedColumns.length > 0 && selectedColumns.includes("cwe")) {
            vulns_csv += `${escapeCSV(vulns[i].cwe_ids.join(", "))},`;
        }
        if (selectedColumns.length < 1 || selectedColumns.includes('descr'))
            vulns_csv += `${escapeCSV(vulns[i]["description"].trim())},`;

        if (vulns_csv.length > 0 && (!has_exploits || (selectedColumns.length > 0 && !selectedColumns.includes('expl'))))
            vulns_csv = vulns_csv.slice(0, -1);

        if (has_exploits && vulns[i].exploits !== undefined && vulns[i].exploits.length > 0 && (selectedColumns.length < 1 || selectedColumns.includes('expl'))) {
            if (onlyShowEDBExploits)
                vulns_csv += `${escapeCSV(reduceToEDBUrls(vulns[i].exploits).join(", "))}`;
            else
                vulns_csv += `${escapeCSV(vulns[i].exploits.join(", "))}`;
        }
        vulns_csv += '\n'
    }

    return vulns_csv;
}


function buildTextualReprFromCPE(cpe) {
    var product_title, cpe_parts, product_type, cpe_condition = '';
    cpe_parts = cpe.split(":");
    cpe_condition = '';

    if (cpe_parts[2] == 'a')
        product_type = 'Software';
    else if (cpe_parts[2] == 'o')
        product_type = 'Operating System';
    else if (cpe_parts[2] == 'h')
        product_type = 'Hardware';

    cpe_parts[3] = cpe_parts[3][0].toUpperCase() + cpe_parts[3].substring(1);
    cpe_parts[4] = cpe_parts[4][0].toUpperCase() + cpe_parts[4].substring(1);
    if (cpe_parts[4].startsWith(cpe_parts[3]))
        cpe_parts[4] = cpe_parts[4].substring(cpe_parts[3].length).trim();
    if (cpe_parts[4].startsWith('_'))
        cpe_parts[4] = cpe_parts[4].substring(1);

    product_title = cpe_parts[3].split('_').map(w => w[0].toUpperCase() + w.substring(1).toLowerCase()).join(' ') + ' ';
    if (cpe_parts[4] && cpe_parts[4] != cpe_parts[3]) {
        var append_words = cpe_parts[4].split('_').map(w => w[0].toUpperCase() + w.substring(1).toLowerCase()).join(' ') + ' ';
        append_words = append_words.replace(/^[\W_]+/, '');
        append_words = append_words.charAt(0).toUpperCase() + append_words.slice(1);
        product_title += append_words;
    }

    if (cpe_parts[5] && cpe_parts[5] != '-' && cpe_parts[5] != '*')
        product_title += cpe_parts[5] + ' ';

    if (cpe_parts[6] && cpe_parts[6] != '-' && cpe_parts[6] != '*')
        product_title += cpe_parts[6] + ' ';

    cpe_parts.slice(7).forEach(cpe_part => {
        if (cpe_part && cpe_part != '-' && cpe_part != '*') {
            var cpe_part = cpe_part[0].toUpperCase() + cpe_part.substring(1);
            cpe_condition += cpe_part.split('_').map(w => w ? w[0].toUpperCase() + w.substring(1).toLowerCase() : '').join(' ') + ' ';
        }
    });

    product_title = product_title.trim();
    cpe_condition = cpe_condition.trim();

    if (cpe_condition)
        return product_type + ': ' + product_title + ' ' + '[' + cpe_condition + ']';

    return product_type + ': ' + product_title
}


function searchVulns(query, product_id, url_query, recaptcha_response) {
    var headers = {}
    if (recaptcha_response !== undefined)
        headers = { 'Recaptcha-Response': recaptcha_response }

    var apiKey = localStorage.getItem('apiKey');
    if (apiKey !== undefined && apiKey !== null && apiKey)
        headers['API-Key'] = apiKey

    $.get({
        url: "/api/search-vulns",
        headers: headers,
        data: url_query,
        success: function (search_results) {
            var search_display_html = "", related_queries_html = '', queryError = false;
            var productIDs = search_results.product_ids, productIDIndex = 0;
            productIDs = Object.values(productIDs).flatMap(pids => pids);

            if (productIDs.length < 1 && search_results.vulns.length < 1) {
                search_display_html = `<h5 class="text-error text-center">Warning: Could not find matching product for query '${htmlEntities(query)}'</h5>`;
                queryError = true;
            }
            else {
                if ((productIDs != undefined && productIDs.length != 0) || Object.keys(search_results.vulns).length != 0) {
                    curVulnData = search_results.vulns;
                    search_display_html = `<div class="row mt-2"><div class="col text-center text-info"><h5 style="font-size: 1.05rem;"><span class="wrap-anywhere">${htmlEntities(query)}</span>`;
                    // show product ID (when searching for just vuln IDs there is none)
                    if (productIDs.length > 0 && productIDs[0].length > 0) {
                        if (product_id != undefined)
                            productIDIndex = productIDs.indexOf(product_id);
                        if (productIDIndex < 0)
                            productIDIndex = 0;
                        search_display_html += `<wbr> (<span class="wrap-anywhere">${htmlEntities(productIDs[productIDIndex])}`;

                        if (productIDs.length > 1) {
                            search_display_html += '<div class="dropdown dropdown-hover dropdown-bottom dropdown-end ml-2"><div class="btn btn-circle btn-outline btn-info btn-xxs"><i class="fa-solid fa-up-right-and-down-left-from-center"></i></div><div class="dropdown-content translate-x-2.5 z-[1] p-3 shadow bg-base-300 rounded-box text-base-content w-56 overflow-wrap sm:text-nowrap sm:w-fit" onclick="document.activeElement.blur();"><h5 class="font-medium text-left text-sm grid grid-cols-[1fr_auto] items-start gap-2"><span>Equivalent product IDs that were included into your search: </span><div class="tooltip tooltip-top text-wrap ml-1" data-tip="Sometimes there are multiple IDs for one product, e.g. because of a rebranding."><i class="fas fa-info-circle text-content text-right"></i></div></h5><ul tabindex="0" class="list-disc pl-6 mt-1 text-left text-sm font-light">';
                            productIDs.splice(productIDIndex, 1);
                            productIDs = productIDs.sort();
                            productIDs.forEach(function (curProductID) {
                                search_display_html += `<li class="mt-1">${htmlEntities(curProductID)}</li>`;
                            });
                            search_display_html += '</ul></div></div>';
                        }
                        search_display_html += `)`;
                    }
                    // add vuln count placeholder
                    search_display_html += ` [<span class="text-sm"><i class="fa-solid fa-bug"></i>&nbsp;<span id="vuln-count-display">15</span></span>]`

                    search_display_html += `</h5></div></div>`;

                    // show EoL data
                    curEOLData = { 'query': query, 'version_status': search_results.version_status };
                    if (search_results.version_status) {
                        if (search_results.version_status.status == 'EOL') {
                            search_display_html += `<div class="row mt-1 mb-3 text-warning text-smxs font-light">${htmlEntities(query)} is end of life. The latest version is ${htmlEntities(search_results.version_status.latest)} (see <a class="link" target="_blank" href="${htmlEntities(search_results.version_status.reference)}">here</a>).<span class="ml-2 text-base-content"><button class="btn btn-sm btn-copy-md align-middle" onclick="copyToClipboardEOLProof(this)"><i class="fa-brands fa-markdown"></i></button></span></div>`;
                        }
                        else if (search_results.version_status.status == 'OUTDATED') {
                            search_display_html += `<div class="row mt-1 mb-3 text-warning text-smxs font-light">${htmlEntities(query)} is out of date. The latest version is ${htmlEntities(search_results.version_status.latest)} (see <a class="link" target="_blank" href="${htmlEntities(search_results.version_status.reference)}">here</a>).<span class="ml-2 text-base-content"><button class="btn btn-sm btn-copy-md align-middle" onclick="copyToClipboardEOLProof(this)"><i class="fa-brands fa-markdown"></i></button></span></div>`;
                        }
                        else if (search_results.version_status.status == 'CURRENT') {
                            search_display_html += `<div class="row mt-1 mb-3 text-success text-smxs font-light">${htmlEntities(query)} is up to date (see <a class="link" target="_blank" href="${htmlEntities(search_results.version_status.reference)}">here</a>).<span class="ml-2 text-base-content"><button class="btn btn-sm btn-copy-md align-middle"><i class="fa-brands fa-markdown" onclick="copyToClipboardEOLProof(this)"></i></button></span></div>`;
                        }
                        else if (search_results.version_status.status == 'N/A') {
                            search_display_html += `<div class="row mt-1 mb-3 text-base-content text-smxs font-light">The latest version of ${htmlEntities(query)} is ${htmlEntities(search_results.version_status.latest)} (see <a class="link" target="_blank" href="${htmlEntities(search_results.version_status.reference)}">here</a>).<span class="ml-2 text-base-content"><button class="btn btn-sm btn-copy-md align-middle" onclick="copyToClipboardEOLProof(this)"><i class="fa-brands fa-markdown"></i></button></span></div>`;
                        }
                    }
                }
                else {
                    search_display_html = `<h5 class="text-error w-full text-center">Warning: Could not find matching software for query '${htmlEntities(query)}'</h5>`;
                    queryError = true;
                }

                if (search_results.hasOwnProperty('pot_product_ids')) {
                    var allProductIDs = formatProductIDSuggestions(search_results.pot_product_ids);
                    if (allProductIDs.length != 0) {
                        var related_queries_html_li = "";
                        for (var i = 0; i < allProductIDs.length; i++) {
                            if (productIDs == null || !productIDs.includes(allProductIDs[i]))
                                related_queries_html_li += `<li class="wrap-anywhere"><a href="${window.location.pathname}?query=${encodeURIComponent(htmlEntities(allProductIDs[i]))}&is-good-product-id=false">${htmlEntities(allProductIDs[i])} &nbsp; &nbsp;(${htmlEntities(buildTextualReprFromCPE(allProductIDs[i]))})</a></li>`
                        }

                        if (related_queries_html_li != "") {
                            related_queries_html = `<div class="divider divider-info text-lg">Related Queries</div>`;
                            related_queries_html += `<div class="grid place-items-center">`;
                            related_queries_html += `<ul class="list-disc text-left pl-6">`;
                            related_queries_html += related_queries_html_li;
                            related_queries_html += `</ul></div>`;
                        }
                    }
                }
            }

            $("#search-display").html(search_display_html);
            onlyShowTheseVulns = null;
            renderSearchResults();
            if (curShownVulnCount < 1 && !queryError)
                $('#vulns').html(noVulnsFoundHtml);

            $("#related-queries-display").html(related_queries_html);
            $("#buttonFilterDataSources").removeClass("btn-disabled");
            $("#buttonFilterVulns").removeClass("btn-disabled");
            $("#buttonManageColumns").removeClass("btn-disabled");
            $("#buttonExportResults").removeClass("btn-disabled");
            currentlySearchingVulns = false;
        },
        error: function (jXHR, textStatus, errorThrown) {
            var errorMsg;
            if ("responseText" in jXHR)
                errorMsg = jXHR["responseText"];
            else
                errorMsg = errorThrown;
            errorMsg = htmlEntities(errorMsg);

            if (jXHR["status"] == 403 && errorMsg.toLowerCase().includes("captcha")) {
                errorMsg += ' Set up a key <a class="link" href="/api/setup">here<a>.';
            }

            $("#vulns").html(`<h5 class="text-error w-full text-center">${errorMsg}</h5>`);

            $("#buttonFilterDataSources").removeClass("btn-disabled");
            $("#buttonFilterVulns").removeClass("btn-disabled");
            $("#buttonManageColumns").removeClass("btn-disabled");
            $("#buttonExportResults").removeClass("btn-disabled");
            currentlySearchingVulns = false;
        }
    });
}

function searchVulnsFromState(state) {
    $("#buttonFilterDataSources").addClass("btn-disabled");
    $("#buttonFilterVulns").addClass("btn-disabled");
    $("#buttonManageColumns").addClass("btn-disabled");
    $("#buttonExportResults").addClass("btn-disabled");
    $('#productIDSuggestions').addClass("hidden");
    $('#productIDSuggestions').html("");
    curShownVulnCount = -1;
    curSelectedProductIDSuggestion = -1;
    searchIgnoreNextKeyup = true;

    $("#search-display").html("");
    $("#related-queries-display").html("");
    $("#vulns").html('<div class="text-lg flex items-center justify-center">Searching for vulnerabilities<span class="loading loading-spinner text-accent ml-3"></span></div>');
    curSortColIdx = 1;
    curSortColAsc = false;
    curVulnData = {};
    curEOLData = {};

    if (typeof grecaptcha !== 'undefined') {
        grecaptcha.ready(function () {
            grecaptcha.execute().then(function (recaptcha_response) {
                searchVulns(state.query, state.productID, state.url_query, recaptcha_response);
            });
        });
    }
    else {
        searchVulns(state.query, state.productID, state.url_query);
    }
}

function searchVulnsAction(actionElement) {
    clearTimeout(doneTypingQueryTimer);

    var query = $('#query').val(), queryEnc, productID;
    if (query === undefined)
        query = '';

    if (actionElement != undefined && actionElement.id.startsWith('product-id-suggestion')) {
        productID = $(actionElement).html();
        queryEnc = encodeURIComponent(productID);
        isGoodProductID = false;
    }
    else {
        queryEnc = encodeURIComponent(query);
    }

    url_query = "query=" + queryEnc;
    new_url = window.location.pathname + '?query=' + queryEnc;

    if (!isGoodProductID) {
        url_query += "&is-good-product-id=false";
        new_url += '&is-good-product-id=false';
    }

    // false is default in backend and filtering is done in frontend
    url_query += "&include-single-version-vulns=true";
    url_query += "&include-patched=true";

    isGoodProductID = true;  // reset for subsequent query that wasn't initiated via URL

    // update URL and search state
    state = {
        query: query,
        url_query: url_query,
        productID: productID,
        isGoodProductID: isGoodProductID
    };
    history.pushState(state, null, new_url);

    searchVulnsFromState(state);
}

function reorderVulns(sortColumnIdx, asc) {
    curSortColIdx = sortColumnIdx;
    curSortColAsc = asc;
    renderSearchResults();
    if (curShownVulnCount < 1)
        $('#vulns').html(noVulnsFoundHtml);
}

function copyToClipboardEOLProof(clickedButton) {
    // copy Markdown proof to clipboard depending on version status
    var markdownProof = '';
    if (curEOLData.version_status) {
        if (curEOLData.version_status.status == 'eol') {
            markdownProof = `${htmlEntities(curEOLData.query)} is end of life. The latest version is ${htmlEntities(curEOLData.version_status.latest)} (see [here](${htmlEntities(curEOLData.version_status.reference)})).`;
        }
        else if (curEOLData.version_status.status == 'outdated') {
            markdownProof = `${htmlEntities(curEOLData.query)} is out of date. The latest version is ${htmlEntities(curEOLData.version_status.latest)} (see [here](${htmlEntities(curEOLData.version_status.reference)})).`;
        }
        else if (curEOLData.version_status.status == 'current') {
            markdownProof = `${htmlEntities(curEOLData.query)} is up to date (see [here](${htmlEntities(curEOLData.version_status.reference)})).`;
        }
        else if (curEOLData.version_status.status == 'N/A') {
            markdownProof = `The latest version of ${htmlEntities(curEOLData.query)} is ${htmlEntities(curEOLData.version_status.latest)} (see [here](${htmlEntities(curEOLData.version_status.reference)})).`;
        }
    }
    navigator.clipboard.writeText(markdownProof);

    // indicate success
    $(clickedButton).removeClass('text-base-content');
    $(clickedButton).addClass('text-success');
    setTimeout(function () {
        $(clickedButton).removeClass('text-success');
        $(clickedButton).addClass('text-base-content');
    }, 1750);
}

function copyToClipboardMarkdownTable() {
    navigator.clipboard.writeText(createVulnsMarkDownTable());
    $('#exportMarkdownIcon').html(exportIconSuccess);
}

function copyToClipboardCSV() {
    navigator.clipboard.writeText(createVulnsCSV());
    $('#exportCSVIcon').html(exportIconSuccess);
}

function copyToClipboardCVSS(cvssClipboardButton) {
    navigator.clipboard.writeText($(cvssClipboardButton).find("b").text());
    $(cvssClipboardButton).find('span').find('span').addClass('text-success');
    $(cvssClipboardButton).find('span').find('span').html('<i class="fa-solid fa-check"></i>');
    document.activeElement.blur();
}

function clearQuery() {
    document.getElementById('query').value = '';
    document.getElementById('query').focus();
}

function changeSearchConfig(configElement) {
    var settingEnabled = false, settingEnabledStr = "false";
    if (configElement.checked) {
        settingEnabled = true;
        settingEnabledStr = "true";
    }

    if (configElement.id == "generalVulnsConfig") {
        ignoreGeneralProductVulns = settingEnabled;
        localStorage.setItem("ignoreGeneralProductVulns", settingEnabledStr);
    }
    else if (configElement.id == "onlyEdbExploitsConfig") {
        onlyShowEDBExploits = settingEnabled;
        localStorage.setItem("onlyShowEDBExploits", settingEnabledStr);
    }
    else if (configElement.id == "onlyShowKEVConfig") {
        onlyShowKEV = settingEnabled;
        localStorage.setItem("onlyShowKEV", settingEnabledStr);
    }
    else if (configElement.id == "showSingleVersionVulnsConfig") {
        showSingleVersionVulns = settingEnabled;
        localStorage.setItem("showSingleVersionVulns", settingEnabledStr);
    }
    else if (configElement.id == "showPatchedVulnsConfig") {
        showPatchedVulns = settingEnabled;
        localStorage.setItem("showPatchedVulns", settingEnabledStr);
    }

    if (!$.isEmptyObject(curVulnData)) {
        renderSearchResults();
        if (curShownVulnCount < 1)
            $('#vulns').html(noVulnsFoundHtml);
    }
}

function changeColumnConfig(columnElement) {
    var vulnTableColumns = [], allCheckType = null;

    if (columnElement.id == 'showColumnAll')
        allCheckType = true
    else if (columnElement.id == 'showColumnNone')
        allCheckType = false

    if (allCheckType != null) {
        columnCheckboxIDs = ['showColumnVulnId', 'showColumnCVSS', 'showColumnEPSS', 'showColumnCWE', 'showColumnDescription', 'showColumnExploits'];
        columnCheckboxIDs.forEach(function (columnCheckboxID) {
            $('#' + columnCheckboxID)[0].checked = allCheckType;
        });
    }

    if ($('#showColumnVulnId')[0].checked)
        vulnTableColumns.push('cve');
    if ($('#showColumnCVSS')[0].checked)
        vulnTableColumns.push('cvss');
    if ($('#showColumnEPSS')[0].checked)
        vulnTableColumns.push('epss');
    if ($('#showColumnCWE')[0].checked)
        vulnTableColumns.push('cwe');
    if ($('#showColumnDescription')[0].checked)
        vulnTableColumns.push('descr');
    if ($('#showColumnExploits')[0].checked)
        vulnTableColumns.push('expl');

    localStorage.setItem('vulnTableColumns', JSON.stringify(vulnTableColumns));

    if (!$.isEmptyObject(curVulnData))
        renderSearchResults();
}

function changeFilterVulns(filterVulnsButton) {
    onlyShowTheseVulns = [];
    var allOrNone = '';

    if (filterVulnsButton != null) {
        if (filterVulnsButton.id == 'filterVulnsNone')
            allOrNone = 'none';
        else {
            onlyShowTheseVulns = null;
            allOrNone = 'all';
        }
    }

    $('.filter-vulns').each(function (i, filterVulnsDiv) {
        filterVulnsDiv = $(filterVulnsDiv);
        if (allOrNone == 'none')
            filterVulnsDiv.find('.checkbox')[0].checked = false;
        else if (allOrNone == 'all')
            filterVulnsDiv.find('.checkbox')[0].checked = true;

        if (onlyShowTheseVulns != null && filterVulnsDiv.find('.checkbox')[0].checked)
            onlyShowTheseVulns.push(filterVulnsDiv.find('.label-text').text().trim());
    });

    if (!$.isEmptyObject(curVulnData))
        renderSearchResults("filterVulnsDropdown");
}

function changeDataSourcesConfig(dataSourcesElement) {
    var allCheckType = null;
    onlyShowTheseVulns = null;  // reset vuln ID selection

    if (dataSourcesElement.id == 'showDataSourcesAll')
        allCheckType = true
    else if (dataSourcesElement.id == 'showDataSourcesNone')
        allCheckType = false

    // determine new excluded data sources
    var excludedDataSources = new Set(JSON.parse(localStorage.getItem("excludedDataSources")));
    if (allCheckType != null) {
        document.querySelectorAll(".filter-data-sources").forEach((el) => {
            if (allCheckType) {
                el.checked = true;
                excludedDataSources.delete(el.dataset.source);
            }
            else {
                el.checked = false;
                excludedDataSources.add(el.dataset.source);
            }
        });
    }
    else {
        if (dataSourcesElement.checked)
            excludedDataSources.delete(dataSourcesElement.dataset.source)
        else
            excludedDataSources.add(dataSourcesElement.dataset.source)
    }
    localStorage.setItem("excludedDataSources", JSON.stringify([...excludedDataSources]));

    // render new checkboxes and vulns table
    document.querySelectorAll(".filter-data-sources").forEach((el) => {
        if (excludedDataSources.has(el.dataset.source))
            el.checked = false;
        else
            el.checked = true;
    });

    if (!$.isEmptyObject(curVulnData))
        renderSearchResults("filterDataSourcesDropdown");
    if (curShownVulnCount < 1)
        $('#vulns').html(noVulnsFoundHtml);
}

function onMinMatchScoreSliderInput(slider) {
    document.getElementById("minMatchScoreLabel").innerText = Number(slider.value).toFixed(2);
}

function onMinMatchScoreSliderChange(slider) {
    minMatchScore = Number(slider.value);
    document.getElementById("minMatchScoreLabel").innerText = minMatchScore.toFixed(2);
    localStorage.setItem('minMatchScore', minMatchScore);
    if (!$.isEmptyObject(curVulnData))
        renderSearchResults();
}

function setUpConfigFromLocalstorage() {
    // init default settings
    if (localStorage.getItem('ignoreGeneralProductVulns') === null) {
        localStorage.setItem('ignoreGeneralProductVulns', 'false');
    }
    if (localStorage.getItem('onlyShowEDBExploits') === null) {
        localStorage.setItem('onlyShowEDBExploits', 'false');
    }
    if (localStorage.getItem('showSingleVersionVulns') === null) {
        localStorage.setItem('showSingleVersionVulns', 'false');
    }
    if (localStorage.getItem('showPatchedVulns') === null) {
        localStorage.setItem('showPatchedVulns', 'true');
    }
    if (localStorage.getItem('minMatchScore') === null) {
        localStorage.setItem('minMatchScore', 0);
    }
    if (localStorage.getItem('excludedDataSources') === null) {
        localStorage.setItem('excludedDataSources', "[]");
    }
    if (localStorage.getItem('excludedVulnIDTypes') === null) {
        localStorage.setItem('excludedVulnIDTypes', "[]");
    }
    if (localStorage.getItem('onlyShowKEV') === null) {
        localStorage.setItem('onlyShowKEV', "false");
    }

    // get configuration from local storage and adjust UI and internal state
    if (localStorage.getItem('ignoreGeneralProductVulns') == 'true') {
        ignoreGeneralProductVulns = true;
        document.getElementById("generalVulnsConfig").checked = true;
    }
    else
        ignoreGeneralProductVulns = false;
    if (localStorage.getItem('onlyShowEDBExploits') == 'true') {
        onlyShowEDBExploits = true;
        document.getElementById("onlyEdbExploitsConfig").checked = true;
    }
    else
        onlyShowEDBExploits = false;
    if (localStorage.getItem('showSingleVersionVulns') == 'true') {
        showSingleVersionVulns = true;
        document.getElementById("showSingleVersionVulnsConfig").checked = true;
    }
    else
        showSingleVersionVulns = false;
    if (localStorage.getItem('showPatchedVulns') == 'true') {
        showPatchedVulns = true;
        document.getElementById("showPatchedVulnsConfig").checked = true;
    }
    else
        showPatchedVulns = false;
    if (localStorage.getItem('onlyShowKEV') == 'true') {
        onlyShowKEV = true;
        document.getElementById("onlyShowKEVConfig").checked = true;
    }
    else
        onlyShowKEV = false;
    minMatchScore = Number(localStorage.getItem('minMatchScore'));
    document.getElementById("minMatchScoreSlider").value = minMatchScore;
    document.getElementById("minMatchScoreLabel").innerText = minMatchScore.toFixed(2);


    // set default columns
    if (localStorage.getItem('vulnTableColumns') === null) {
        // on small screens hide exploits by default
        const isSmallScreen = window.matchMedia('(max-width: 767px)').matches;
        if (isSmallScreen)
            localStorage.setItem('vulnTableColumns', '["cve", "cvss", "descr"]');
        else
            localStorage.setItem('vulnTableColumns', '["cve", "cvss", "descr", "expl"]');
    }
    var vulnTableColumns = JSON.parse(localStorage.getItem('vulnTableColumns'))

    if (vulnTableColumns.includes('cve'))
        document.getElementById("showColumnVulnId").checked = true;
    if (vulnTableColumns.includes('cvss'))
        document.getElementById("showColumnCVSS").checked = true;
    if (vulnTableColumns.includes('epss'))
        document.getElementById("showColumnEPSS").checked = true;
    if (vulnTableColumns.includes('cwe'))
        document.getElementById("showColumnCWE").checked = true;
    if (vulnTableColumns.includes('descr'))
        document.getElementById("showColumnDescription").checked = true;
    if (vulnTableColumns.includes('expl'))
        document.getElementById("showColumnExploits").checked = true;
}

function initQuery() {
    if (location.search !== '' && location.search !== '?') {
        var url = new URL(document.location.href);
        var params = new URLSearchParams(url.search);
        var init_query = params.get('query');
        if (init_query !== null)
            $('#query').val(htmlEntities(init_query));

        var is_good_product_id = params.get('is-good-product-id');
        if (String(is_good_product_id).toLowerCase() === "false")
            isGoodProductID = false;

        if (init_query !== null)
            searchVulnsAction();
    }
}

function fixDropdownClicking() {
    $('.dropdown').find('.btn:first').on('mousedown', function (event) {
        var closestDropdown = document.activeElement.closest('.dropdown')
        if (closestDropdown !== null && closestDropdown == event.target.closest('.dropdown')) {
            event.preventDefault();
            document.activeElement.blur();
        }
    });
}

function formatProductIDSuggestions(productIDInfos) {
    var allProductIDs = [];

    // flatten dict into list of product IDs
    for (const productIDType in productIDInfos) {
        for (const [productID, score] of productIDInfos[productIDType]) {
            allProductIDs.push([productID, score]);
        }
    }

    // sort list of product IDs with score by score (keep created IDs atop, which is marked by negative score)
    allProductIDs.sort((p1, p2) => {
        const absP1 = Math.abs(p1[1]);
        const absP2 = Math.abs(p2[1]);

        if (absP1 !== absP2) {
            return absP2 - absP1;
        } else {
            return p1[1] - p2[1]; // negative comes before positive if equal
        }
    });

    // remap list to only the product IDs
    return allProductIDs.map(([str]) => str);
}

function retrieveProductIDSuggestions(url_query, recaptcha_response) {
    var headers = {}
    if (recaptcha_response !== undefined)
        headers['Recaptcha-Response'] = recaptcha_response

    var apiKey = localStorage.getItem('apiKey');
    if (apiKey !== undefined && apiKey !== null && apiKey)
        headers['API-Key'] = apiKey

    $.get({
        url: "/api/product-id-suggestions",
        data: url_query,
        headers: headers,
        success: function (productIDInfos) {
            if (productIDInfos === null || typeof productIDInfos !== 'object' || Array.isArray(productIDInfos)) {
                console.log(productIDInfos)
                $('#productIDSuggestions').html('<span class="text-error">An error occured, see console</span>');
            }
            else {
                var allProductIDs = formatProductIDSuggestions(productIDInfos.pot_product_ids);
                if (allProductIDs.length != 0) {
                    var dropdownContent = '<ul class="menu menu-md p-1 bg-base-200 rounded-box w-full">';
                    for (var i = 0; i < allProductIDs.length; i++) {
                        dropdownContent += `<li tabindex="0" class="my-0 py-0"><a class="break-all" id="product-id-suggestion-${i}" onclick="searchVulnsAction(this)">${htmlEntities(allProductIDs[i])}</a></li>`;
                        if (i < allProductIDs.length - 1)
                            dropdownContent += `<div class="divider my-1 py-0 h-auto"></div>`;
                    }
                    dropdownContent += '</ul>';
                    $('#productIDSuggestions').html(dropdownContent);
                }
                else {
                    $('#productIDSuggestions').html(`<div class="p-1">No possible product IDs found</div>`);
                }
            }
            curSelectedProductIDSuggestion = -1
            suggestedQueriesJustOpened = true;
            setTimeout(function () {
                suggestedQueriesJustOpened = false;
            }, 400);
        },
        error: function (jXHR, textStatus, errorThrown) {
            var errorMsg;
            if ("responseText" in jXHR)
                errorMsg = jXHR["responseText"];
            else
                errorMsg = errorThrown;

            console.log(errorMsg);

            if (jXHR["status"] == 403 && errorMsg.toLowerCase().includes("captcha")) {
                $('#productIDSuggestions').html('<span class="text-error">No valid API key / CAPTCHA provided. Set up a key <a class="link" onmousedown="location.href = \'/api/setup\'">here<a>.');
            }
            else {
                $('#productIDSuggestions').html('<span class="text-error">' + htmlEntities(errorMsg) + '</span>');
            }
        }
    });
}

function doneTypingQuery() {
    // user paused or finished typing query --> retrieve and show product ID suggestions
    $('#productIDSuggestions').html('Searching for products and IDs<div class="loading loading-spinner ml-2"></div>');
    $('#productIDSuggestions').removeClass('hidden');

    var query = $('#query').val();
    if (query === undefined)
        query = '';

    // no product ID suggestions for vuln IDs search
    if (IS_VULN_ID_QUERY_RE.test(query.trim())) {
        var dropdownContent = `<ul class="menu menu-md p-1 bg-base-200 rounded-box w-full"><li tabindex="0"><a class="text-nowrap whitespace-nowrap" id="product-id-suggestion-0" onclick="searchVulnsAction(this)">${query.trim()}</a></li></ul>`;
        $('#productIDSuggestions').html(dropdownContent);
        return;
    }

    var queryEnc = encodeURIComponent(query);
    var url_query = "query=" + queryEnc;

    if (typeof grecaptcha !== 'undefined') {
        grecaptcha.ready(function () {
            grecaptcha.execute().then(function (recaptcha_response) {
                retrieveProductIDSuggestions(url_query, recaptcha_response);
            });
        });
    }
    else {
        retrieveProductIDSuggestions(url_query);
    }
}

function closeProductIDSuggestions(event) {
    // Check that new focused element lies without the queryInputConstruct / dropdown
    var newFocusedElement = event.relatedTarget;
    if (newFocusedElement === null || newFocusedElement.closest('#queryInputConstruct') === null) {
        $('#productIDSuggestions').addClass('hidden');
    }
}

function ensureSuggestionVisible(suggestionElement) {
    const dropdownMenu = $('#productIDSuggestions')[0];
    const suggestionElementRect = suggestionElement.getBoundingClientRect();
    const dropdownRect = dropdownMenu.getBoundingClientRect();

    if (suggestionElementRect.top < dropdownRect.top) {
        dropdownMenu.scrollTop -= (dropdownRect.top - suggestionElementRect.top);
    } else if (suggestionElementRect.bottom > dropdownRect.bottom) {
        dropdownMenu.scrollTop += (suggestionElementRect.bottom - dropdownRect.bottom);
    }
}

function moveProductIDSuggestionUpDown(event) {
    // move currently selected product ID suggestion up or down depending on event
    if (curSelectedProductIDSuggestion > -1)
        $('#product-id-suggestion-' + curSelectedProductIDSuggestion).removeClass('my-menu-item-hover');

    if (event.keyCode == 38)
        curSelectedProductIDSuggestion--;
    else if (event.keyCode == 40)
        curSelectedProductIDSuggestion++;

    // wrap around if moving below available suggestions or above them
    if (curSelectedProductIDSuggestion < -1)
        curSelectedProductIDSuggestion = $("#productIDSuggestions").find('ul').children('li').length - 1;
    else if (curSelectedProductIDSuggestion > $("#productIDSuggestions").find('ul').children('li').length - 1)
        curSelectedProductIDSuggestion = -1;

    if (curSelectedProductIDSuggestion > -1) {
        const suggestionElement = $('#product-id-suggestion-' + curSelectedProductIDSuggestion);
        suggestionElement.addClass('my-menu-item-hover');
        ensureSuggestionVisible(suggestionElement[0]);
    }
}

function openVulnIDTypesSelection() {
    const dropdown = document.getElementById('vuln-ids-config-ms-dropdown');
    isVulnIDTypesSelectionOpen = true;
    dropdown.classList.remove('hidden');
    document.getElementById('vuln-ids-config-ms-arrow').style.transform = 'rotate(180deg)';
}

function closeVulnIDTypesSelection() {
    const dropdown = document.getElementById('vuln-ids-config-ms-dropdown');
    isVulnIDTypesSelectionOpen = false;
    dropdown.classList.add('hidden');
    document.getElementById('vuln-ids-config-ms-arrow').style.transform = '';
}

function rerenderOnVulnIDTypesSelection(allTypes, rerenderVulns) {
    const excludedTypes = JSON.parse(localStorage.getItem("excludedVulnIDTypes"));
    const shownTypes = allTypes.filter(type => !excludedTypes.includes(type));
    const placeholder = document.getElementById('vuln-ids-config-ms-ph');
    // show 2 vuln ID types max
    placeholder.textContent = shownTypes.length
        ? shownTypes.slice(0, 2).join(', ') + (shownTypes.length > 2 ? ` +${shownTypes.length - 2}` : '')
        : 'Pick ID Types ...';
    placeholder.className = `flex-1 ${shownTypes.length ? 'text-base-content' : 'text-base-content/40'}`;

    if (!$.isEmptyObject(curVulnData) && rerenderVulns) {
        renderSearchResults("excludedVulnIDTypes");
        if (curShownVulnCount < 1)
            $('#vulns').html(noVulnsFoundHtml);
    }
}

function renderVulnIDTypesSelectionOptions(curShownTypes) {
    let excludedVulnIDTypes = JSON.parse(localStorage.getItem('excludedVulnIDTypes'));
    let allTypes = excludedVulnIDTypes;
    if (curShownTypes != undefined) {
        allTypes = [...new Set([...allTypes, ...curShownTypes])].sort();
    }

    const vulnIDTypesMS = document.getElementById('vuln-ids-config-ms-opts');
    vulnIDTypesMS.innerHTML = '';
    if (allTypes.length < 1) {
        vulnIDTypesMS.innerHTML = '<div class="py-2 text-sm">Please search first.</div>'
    }
    allTypes.forEach(type => {
        const li = document.createElement('li');
        const label = document.createElement('label');
        const checkbox = document.createElement('input');

        label.className = 'flex items-center justify-between px-3 py-2 w-full cursor-pointer hover:bg-base-200 text-sm';
        checkbox.type = 'checkbox';
        checkbox.className = 'checkbox checkbox-sm checkbox-primary';
        checkbox.checked = !excludedVulnIDTypes.includes(type);
        checkbox.addEventListener('change', () => {
            let newExcluded = JSON.parse(localStorage.getItem('excludedVulnIDTypes'));
            if (checkbox.checked)
                // remove from excluded vuln ID types
                newExcluded = newExcluded.filter(item => item !== type);
            else
                // add to excluded vuln ID types
                newExcluded.push(type);
            localStorage.setItem("excludedVulnIDTypes", JSON.stringify([...newExcluded]));

            rerenderOnVulnIDTypesSelection(allTypes, true);
        });
        label.appendChild(document.createTextNode(type));
        label.appendChild(checkbox);
        li.appendChild(label);
        vulnIDTypesMS.appendChild(li);
    });
}

function vulnIDTypesSelectionAllNone(all) {
    const vulnIDTypesMS = document.getElementById('vuln-ids-config-ms-opts');
    const labels = vulnIDTypesMS.querySelectorAll("li label");
    let excludedVulnIDTypes = [], allTypes = [];
    labels.forEach(label => {
        let vulnIDType = label.childNodes[0].textContent.trim();
        allTypes.push(vulnIDType);
        const checkbox = label.querySelector("input[type='checkbox']");
        if (all)
            checkbox.checked = true;
        else {
            checkbox.checked = false;
            excludedVulnIDTypes.push(vulnIDType);
        }
    });
    localStorage.setItem("excludedVulnIDTypes", JSON.stringify(excludedVulnIDTypes));
    rerenderOnVulnIDTypesSelection(allTypes, true);
}

function loadMoreVulnRows() {
    if (curVulnsSorted.length > 0) {
        // load more rows HTML
        const vulnsHtml = createNextVulnRowBatchHtml();

        const template = document.createElement('template');
        template.innerHTML = vulnsHtml;

        const tbody = document.getElementById('vulns-tbody');
        tbody.appendChild(template.content);

        // wait for next animation frame and the resize table with the dynamic source badge
        requestAnimationFrame(() => {
            resizeSearchVulnsTable();
        });

        initFlowbite();
        fixDropdownClicking();
    }
}


/* init */

// enables the user to press return on the query text field to make the query
$("#query").keypress(function (event) {
    var keycode = (event.keyCode ? event.keyCode : event.which);
    if (keycode == "13") {
        if (!$("#productIDSuggestions").hasClass("hidden")) {
            var highlightedProductIDSuggestion = null;
            if ($("#productIDSuggestions").find('ul').length > 0) {
                highlightedProductIDSuggestion = $("#productIDSuggestions").find('.my-menu-item-hover');
                if (!highlightedProductIDSuggestion || curSelectedProductIDSuggestion == -1)
                    searchVulnsAction();
                else
                    document.getElementById('product-id-suggestion-' + curSelectedProductIDSuggestion).click();
            }
        }
    }
});

// check for API key
if (localStorage.getItem('apiKey') !== null)
    document.cookie = 'isAPIKeyConfigured=true; secure; path=/';

// fix dropdown open buttons to close again on click
fixDropdownClicking();

// set up configuration from LocalStorage
setUpConfigFromLocalstorage();


// Init and set up vuln ID types selection
var isVulnIDTypesSelectionOpen = false;
document.getElementById('vuln-ids-config-ms-trigger').addEventListener('click', () => isVulnIDTypesSelectionOpen ? closeVulnIDTypesSelection() : openVulnIDTypesSelection());

document.addEventListener('pointerdown', e => {
    // Close multi-select on outside click, but not when clicking inside the dropdown
    const wrap = document.getElementById('vuln-ids-config-ms-wrap');
    if (!wrap.contains(e.target)) closeVulnIDTypesSelection();
});

document.getElementById('vuln-ids-config-ms-all').addEventListener('click', () => {
    vulnIDTypesSelectionAllNone(true);
});

document.getElementById('vuln-ids-config-ms-none').addEventListener('click', () => {
    vulnIDTypesSelectionAllNone(false);
});

renderVulnIDTypesSelectionOptions();


// check for existing query in URL and insert its parameters
initQuery();

// register timers and functions for query input field
// on keyup, start the countdown to register finished typing
queryInput.on('keyup', function (event) {
    if (event.keyCode !== undefined) {
        // arrows (up: 38 ; down: 40)
        if ([38, 40].includes(event.keyCode) && !$('#productIDSuggestions').hasClass('hidden') && $("#productIDSuggestions").find('ul') != null) {
            if (arrowKeyUpDownInterval !== null) {
                clearInterval(arrowKeyUpDownInterval);
                arrowKeyUpDownInterval = null;
            }
            if (arrowKeyUpDownHoldDetectionTimer !== null) {
                clearTimeout(arrowKeyUpDownHoldDetectionTimer);
                arrowKeyUpDownHoldDetectionTimer = null;
            }
            event.preventDefault();  // prevent jumping of cursor to start or end
        }
        // any key except CTRL, OPTION, CMD/SUPER/Windows, ESC
        else if (![13, 17, 18, 27, 91, 229].includes(event.keyCode)) {
            clearTimeout(doneTypingQueryTimer);
            if (!searchIgnoreNextKeyup)
                doneTypingQueryTimer = setTimeout(doneTypingQuery, doneTypingQueryInterval);
            searchIgnoreNextKeyup = false;
        }
    }
});

// on keydown, clear the typing countdown and hide dropdown
queryInput.on('keydown', function (event) {
    if (event.keyCode !== undefined) {
        if ([38, 40].includes(event.keyCode) && !$('#productIDSuggestions').hasClass('hidden') && $("#productIDSuggestions").find('ul') != null) {
            event.preventDefault();  // prevent jumping of cursor to start or end

            // register key press only if no interval is running or about to run
            if (arrowKeyUpDownInterval === null && arrowKeyUpDownHoldDetectionTimer == null) {
                // immediately trigger once
                moveProductIDSuggestionUpDown(event);

                // set a timer to detect held down key and initiate a repeated interval
                arrowKeyUpDownHoldDetectionTimer = setTimeout(() => {
                    arrowKeyUpDownInterval = setInterval(() => {
                        moveProductIDSuggestionUpDown(event);
                    }, arrowKeyUpDownIntervalTime);
                }, arrowKeyUpDownHoldDetectionTime);
            }
        }
        // any key except CTRL, OPTION, CMD/SUPER/Windows
        else if (![13, 17, 18, 37, 39, 91, 229].includes(event.keyCode)) {
            clearTimeout(doneTypingQueryTimer);
            $('#productIDSuggestions').addClass("hidden");
            $('#productIDSuggestions').html("");
        }
    }
});

// focus on query input field at the beginning
window.addEventListener("load", function () {
    queryInput.focus();
});

// resize vuln table on screen resize
window.addEventListener("resize", resizeSearchVulnsTable);

// enable browser history backwards and forwards
window.addEventListener("popstate", (event) => {
    if (event.state) {
        if (event.state.query != undefined)
            $('#query').val(htmlEntities(event.state.query));
        if (event.state.isGoodProductID != undefined)
            isGoodProductID = event.state.isGoodProductID;
        searchVulnsFromState(event.state);
    }
    else {
        $('#query').val("");
        $('#productIDSuggestions').html("");
        $("#search-display").html("");
        $("#vulns").html("");
        $("#related-queries-display").html("");
    }
});

// enable infinite scroll for vuln tables
window.addEventListener('scroll', function () {
    const tbody = document.getElementById('vulns-tbody');
    if (tbody == null)
        return;

    // load more vulns when the table bottom is within 300px of the viewport bottom
    const tbodyBottom = tbody.getBoundingClientRect().bottom;
    if (tbodyBottom - window.innerHeight < 300)
        loadMoreVulnRows();
});
