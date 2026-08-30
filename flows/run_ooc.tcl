set_param general.maxThreads 1
set repo [file normalize [file join [file dirname [info script]] ..]]
if {[llength $argv] != 1} {error {USAGE: run_ooc.tcl NEW_BUILD_ROOT}}
set build [file normalize [lindex $argv 0]]
if {[file exists $build]} {error "BUILD_ROOT_EXISTS=$build"}
file mkdir $build

set matched_sources [list \
    [file join $repo rtl common keep_count32.v] \
    [file join $repo rtl matched sha384_matched_tiny_padder.v] \
    [file join $repo rtl matched sha384_matched_tiny_round1.v] \
    [file join $repo rtl matched sha384_matched_tiny_sched1.v] \
    [file join $repo rtl matched sha384_matched_tiny_state.v] \
    [file join $repo rtl matched sha384_matched_ctrl.v] \
    [file join $repo rtl matched sha384_matched_tiny_core.v] \
    [file join $repo rtl matched sha384_matched_core.v] \
    [file join $repo rtl matched sha384_matched_stream_u1_wrap.v] \
    [file join $repo rtl matched sha384_matched_oneshot_service.v] \
    [file join $repo rtl matched sha384_hmac_hkdf_matched_service.v]]
set area_sources [list \
    [file join $repo rtl area sha384_area_oneshot.v] \
    [file join $repo rtl area sha384_hmac_hkdf_area_service.v]]

proc write_text {path lines} {
    set fh [open $path w]
    foreach line $lines {puts $fh $line}
    close $fh
}
proc metric {text pattern} {
    if {![regexp $pattern $text -> value]} {error "METRIC_PARSE=$pattern"}
    return $value
}
proc run_one {repo build profile top sources} {
    set root [file join $build $profile]
    create_project [string tolower $profile] [file join $root project] -part xc7a100tcsg324-1
    set_property target_language Verilog [current_project]
    set_property include_dirs [list [file join $repo rtl common]] [current_fileset]
    foreach source $sources {
        if {![file exists $source]} {error "SOURCE_MISSING=$source"}
        add_files -norecurse $source
    }
    add_files -fileset constrs_1 -norecurse [file join $repo flows sha384_100mhz.xdc]
    set_property top $top [current_fileset]
    set_property STEPS.SYNTH_DESIGN.ARGS.FLATTEN_HIERARCHY none [get_runs synth_1]
    update_compile_order -fileset sources_1
    synth_design -mode out_of_context -top $top -part xc7a100tcsg324-1 -flatten_hierarchy none
    set blackboxes [llength [get_cells -quiet -hier -filter {IS_BLACKBOX}]]
    if {$blackboxes != 0} {error "${profile}_BLACKBOX_COUNT=$blackboxes"}
    report_utilization -file [file join $root utilization.rpt]
    report_utilization -hierarchical -hierarchical_depth 16 -file [file join $root hierarchy.rpt]
    report_timing_summary -delay_type min_max -report_unconstrained -file [file join $root timing_summary.rpt]
    report_timing -delay_type max -max_paths 20 -nworst 1 -input_pins -file [file join $root worst_setup.rpt]
    write_checkpoint -force [file join $root ${profile}_100mhz_ooc.dcp]
    set util [report_utilization -return_string]
    set timing [report_timing_summary -delay_type min_max -return_string]
    set lut [metric $util {\|\s+Slice LUTs\*?\s+\|\s+([0-9]+)\s+\|}]
    set logic [metric $util {\|\s+LUT as Logic\s+\|\s+([0-9]+)\s+\|}]
    set lutram [metric $util {\|\s+LUT as Memory\s+\|\s+([0-9]+)\s+\|}]
    set ff [metric $util {\|\s+Slice Registers\s+\|\s+([0-9]+)\s+\|}]
    set bram [metric $util {\|\s+Block RAM Tile\s+\|\s+([0-9.]+)\s+\|}]
    set dsp [metric $util {\|\s+DSPs\s+\|\s+([0-9]+)\s+\|}]
    set setup [get_timing_paths -quiet -delay_type max -max_paths 1 -nworst 1]
    set wns [get_property SLACK $setup]
    set failing [llength [get_timing_paths -quiet -delay_type max -max_paths 100000 -nworst 1 -slack_lesser_than 0.0]]
    write_text [file join $root summary.txt] [list \
        "PROFILE=$profile" "TOP=$top" {PART=xc7a100tcsg324-1} \
        {CLOCK_PERIOD_NS=10.000} {CLOCK_FREQUENCY_MHZ=100} \
        "LUT=$lut" "LOGIC_LUT=$logic" "LUTRAM=$lutram" "FF=$ff" \
        "BRAM_TILE=$bram" "DSP=$dsp" "BLACKBOX=$blackboxes" \
        "WNS_NS=$wns" "FAILING_SETUP_ENDPOINTS=$failing" \
        {SYNTH_COMMAND_STATUS=PASS}]
    # Vivado batch commands raise Tcl errors on synthesis/report failures.
    # Message totals are audited from the preserved batch log because Vivado
    # 2025.2 does not expose the historical get_messages command.
    if {$failing != 0} {
        error "${profile}_OOC_GATE=SETUP:$failing"
    }
    puts "SHA384_DONOR_OOC_PASS=$profile LUT=$lut FF=$ff BRAM=$bram DSP=$dsp WNS=$wns"
    close_project
}

run_one $repo $build MATCHED sha384_hmac_hkdf_matched_service $matched_sources
run_one $repo $build AREA sha384_hmac_hkdf_area_service $area_sources
puts {SHA384_DONOR_ALL_OOC_PASS}
