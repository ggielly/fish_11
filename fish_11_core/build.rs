use vergen::Build;

fn main() {
    let build = Build::all_build();
    let mut emitter = vergen::Emitter::default();
    emitter.add_instructions(&build).unwrap();
    emitter.emit().unwrap();
}
