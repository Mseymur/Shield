// Above a chat that stopped at a change no device could apply (e2ee/client.js repair). The conversation stays readable.
const RepairNotice = ({ isOwner, ownerName, isBusy, onRepair, onLeave }) => (
  <div className="room-legacy-note" role="status">
    <p>
      <strong>This chat is on hold.</strong> Someone sent a change that doesn’t work. You can still read what’s here.
    </p>
    {isOwner ? (
      <div className="room-note-actions">
        <button type="button" className="btn btn-primary btn-sm" onClick={onRepair} disabled={isBusy}>
          {isBusy ? 'Repairing…' : 'Repair chat'}
        </button>
      </div>
    ) : (
      <>
        <p>
          Ask <bdi>{ownerName}</bdi> to open it and repair it.
          {onLeave && ' If it only stopped for you, leave and ask for a new invite; that deletes the messages on this device.'}
        </p>
        {onLeave && (
          <div className="room-note-actions">
            <button type="button" className="btn btn-secondary btn-sm" onClick={onLeave} disabled={isBusy}>Leave chat</button>
          </div>
        )}
      </>
    )}
  </div>
);

export default RepairNotice;
