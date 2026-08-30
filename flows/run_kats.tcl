set_param general.maxThreads 1
set repo [file normalize [file join [file dirname [info script]] ..]]
if {[llength $argv] < 1 || [llength $argv] > 2} {error {USAGE: run_kats.tcl NEW_BUILD_ROOT ?MATCHED|AREA?}}
set build [file normalize [lindex $argv 0]]
set selected [expr {[llength $argv] == 2 ? [string toupper [lindex $argv 1]] : {ALL}}]
if {[file exists $build]} {error "BUILD_ROOT_EXISTS=$build"}
file mkdir $build
set generated [file join $build generated]
file mkdir $generated
puts [exec python [file join $repo scripts generate_kat_vectors.py] [file join $generated sha384_kat_vectors.vh]]

# Explicit order prevents the inactive architecture from entering a build.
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

proc run_one {repo build generated profile sources define} {
    foreach source $sources {if {![file exists $source]} {error "SOURCE_MISSING=$source"}}
    set project [file join $build [string tolower $profile]]
    create_project [string tolower $profile] $project -part xc7a100tcsg324-1
    set_property target_language Verilog [current_project]
    set_property include_dirs [list [file join $repo rtl common] $generated] [current_fileset]
    add_files -norecurse $sources
    add_files -fileset sim_1 -norecurse [file join $repo tb tb_sha384_hmac_hkdf_service.v]
    if {$define ne {}} {set_property verilog_define [list $define] [get_filesets sim_1]}
    set_property top tb_sha384_hmac_hkdf_service [get_filesets sim_1]
    set_property xsim.simulate.runtime all [get_filesets sim_1]
    update_compile_order -fileset sources_1
    update_compile_order -fileset sim_1
    launch_simulation -simset sim_1 -mode behavioral
    close_sim
    set log_path [file join $project [string tolower $profile].sim sim_1 behav xsim simulate.log]
    set fh [open $log_path r]; set log [read $fh]; close $fh
    if {[regexp -all {SHA384_DONOR_KAT_PASS} $log] != 99} {error "${profile}_KAT_COUNT"}
    if {[string first {SHA384_DONOR_REGRESSION_PASS} $log] < 0 ||
        [string first {SHA384_DONOR_FAIL} $log] >= 0} {error "${profile}_REGRESSION_GATE"}
    puts "SHA384_DONOR_KAT_GATE_PASS=$profile"
    close_project
}

if {$selected eq {ALL} || $selected eq {MATCHED}} {
    run_one $repo $build $generated MATCHED $matched_sources {}
}
if {$selected eq {ALL} || $selected eq {AREA}} {
    run_one $repo $build $generated AREA $area_sources SHA384_ARCH_AREA
}
if {$selected ni {ALL MATCHED AREA}} {error "PROFILE_INVALID=$selected"}
puts {SHA384_DONOR_ALL_KATS_PASS}
