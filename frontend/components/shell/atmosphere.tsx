/** Fixed full-viewport backdrop: drifting accent light, panning grid, scanline sweep, grain, vignette. */
export function Atmosphere() {
  return (
    <div aria-hidden className="atmosphere">
      <div className="atmosphere-light a" />
      <div className="atmosphere-light b" />
      <div className="atmosphere-grid" />
      <div className="atmosphere-scan" />
      <div className="atmosphere-grain" />
      <div className="atmosphere-vignette" />
    </div>
  );
}
