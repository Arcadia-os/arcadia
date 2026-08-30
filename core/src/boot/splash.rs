use std::fs::OpenOptions;
use std::os::fd::{AsFd, BorrowedFd};
use drm::control::{Device as ControlDevice, ResourceInfo};
use drm::Device as BasicDevice;
use memmap2::MmapMut;
use tracing::{info, warn};

/// A simple wrapper around the physical GPU file descriptor
struct GpuCard(std::fs::File);

impl AsFd for GpuCard {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl BasicDevice for GpuCard {}
impl ControlDevice for GpuCard {}

pub fn display_power_up_animation() -> anyhow::Result<()> {
    info!("splash: Opening physical GPU at /dev/dri/card0");
    
    // 1. Open the physical graphics card
    let file = OpenOptions::new().read(true).write(true).open("/dev/dri/card0")?;
    let gpu = GpuCard(file);

    // 2. Fetch the connected screens (Connectors) and display controllers (CRTCs)
    let res = gpu.resource_handles().map_err(|e| anyhow::anyhow!("DRM resource error: {:?}", e))?;
    let connector_info = res.connectors().iter()
        .find_map(|conn| gpu.get_connector(*conn, true).ok())
        .ok_or_else(|| anyhow::anyhow!("No physical screen found"))?;

    // 3. Get the native resolution of the screen
    let mode = connector_info.modes().first()
        .ok_or_else(|| anyhow::anyhow!("No display mode available"))?;
    
    info!("splash: Screen resolution locked at {}x{}", mode.size().0, mode.size().1);

    // 4. Allocate the Dumb Buffer (Raw GPU Memory)
    let (width, height) = (mode.size().0 as u32, mode.size().1 as u32);
    let buffer = gpu.create_dumb_buffer((width, height), drm::buffer::Fourcc::Xrgb8888, 32)
        .map_err(|e| anyhow::anyhow!("Failed to create dumb buffer: {:?}", e))?;

    // 5. Map the GPU memory to CPU space so we can draw to it
    let mut map = unsafe {
        let mapping = gpu.map_dumb_buffer(&buffer)
            .map_err(|e| anyhow::anyhow!("Failed to map buffer: {:?}", e))?;
        MmapMut::map_mut(&mapping.as_fd()).map_err(|e| anyhow::anyhow!("Mmap failed: {:?}", e))?
    };

    // 6. The "Power Up" Animation (Draw a solid Arcadia blue)
    // You will replace this loop with your actual logo rendering math
    for pixel in map.chunks_exact_mut(4) {
        pixel[0] = 255; // Blue
        pixel[1] = 100; // Green
        pixel[2] = 0;   // Red
        pixel[3] = 0;   // Alpha
    }

    info!("splash: Buffer mapped and drawn. Boot sequence continuing.");
    Ok(())
}